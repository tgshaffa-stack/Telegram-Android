#!/usr/bin/env python3
"""Point a loyldg/mytelegram-android checkout at our own gramsrv server.

Rewrites, in TMessagesProj/jni/tgnet/:
  * Datacenter IPs        (ConnectionsManager.cpp: ipv4/port/port2)
  * Default ports         (Datacenter.cpp return, Datacenter.h defaultPorts)
  * RSA public key        (Handshake.cpp, Datacenter.cpp, ConnectionsManagerEngine.cpp)
  * Key fingerprint const (Handshake.cpp serverPublicKeysFingerprints.push_back)

Optionally also:
  * APP_PACKAGE in gradle.properties          (--package)
  * AppName string in res/values/strings.xml  (--app-name)
  * APP_ID / APP_HASH in BuildVars.java       (--api-id / --api-hash)

Usage:
  patch_android.py --root /path/to/mytelegram-android \
      --ip 103.121.48.73 --port 2398 \
      --pubkey server/server-rsa-pub.pem \
      --package com.mygram.messenger --app-name MyGram
"""
import argparse
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from rsa_fingerprint import fingerprint, pem_lines  # noqa: E402

RSA_BLOCK = re.compile(
    r'"-----BEGIN RSA PUBLIC KEY-----\\n"'
    r'(?:[ \t]*\r?\n?[ \t]*"[^"]*\\n")*'
    r'[ \t]*\r?\n?[ \t]*"-----END RSA PUBLIC KEY-----"'
)


def c_literals(pem: str, indent: str) -> str:
    parts = ['"-----BEGIN RSA PUBLIC KEY-----\\n"']
    parts += [f'"{line}\\n"' for line in pem_lines(pem)]
    parts.append('"-----END RSA PUBLIC KEY-----"')
    return ("\n" + indent).join(parts)


def replace_rsa_blocks(text: str, pem: str, label: str) -> tuple[str, int]:
    count = 0

    def sub(m: re.Match) -> str:
        nonlocal count
        count += 1
        # indentation of the line the block starts on
        line_start = text.rfind("\n", 0, m.start()) + 1
        indent_match = re.match(r"[ \t]*", text[line_start:m.start()])
        indent = indent_match.group(0) if indent_match else ""
        return c_literals(pem, indent)

    new_text = RSA_BLOCK.sub(sub, text)
    if count == 0:
        raise SystemExit(f"patch_android: no RSA public key block found in {label}")
    return new_text, count


def patch_file(path: pathlib.Path, transforms, label: str) -> None:
    text = path.read_text()
    original = text
    for fn in transforms:
        text = fn(text)
    if text != original:
        path.write_text(text)
        print(f"patched {label}")
    else:
        print(f"unchanged {label}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", required=True, type=pathlib.Path, help="mytelegram-android checkout")
    ap.add_argument("--ip", required=True, help="server advertise IP (IPv4), e.g. 103.121.48.73")
    ap.add_argument("--port", required=True, type=int, help="MTProto port, e.g. 2398")
    ap.add_argument("--pubkey", required=True, type=pathlib.Path, help="server RSA public key PEM (PKCS#1 or SPKI)")
    ap.add_argument("--package", help="applicationId base, e.g. com.mygram.messenger")
    ap.add_argument("--app-name", help="display app name, e.g. MyGram")
    ap.add_argument("--api-id", type=int, help="own Telegram api_id for BuildVars.java")
    ap.add_argument("--api-hash", help="own Telegram api_hash for BuildVars.java")
    args = ap.parse_args(argv)

    root = args.root
    tgnet = root / "TMessagesProj/jni/tgnet"
    pem = args.pubkey.read_text()
    fp = fingerprint(pem)
    print(f"server RSA fingerprint: 0x{fp:016x}  endpoint {args.ip}:{args.port}")

    def sub_required(pattern, repl, label):
        def fn(text):
            new_text, n = re.subn(pattern, repl, text, flags=re.MULTILINE)
            if n == 0:
                raise SystemExit(f"patch_android: pattern not found for {label}: {pattern}")
            print(f"  {label}: {n} replacement(s)")
            return new_text
        return fn

    def rsa(label):
        def fn(text):
            new_text, n = replace_rsa_blocks(text, pem, label)
            print(f"  {label}: {n} RSA block(s)")
            return new_text
        return fn

    patch_file(tgnet / "ConnectionsManager.cpp", [
        sub_required(r'std::string ipv4="[^"]*"', f'std::string ipv4="{args.ip}"', "ipv4"),
        sub_required(r'uint32_t port=\d+;', f"uint32_t port={args.port};", "port"),
        sub_required(r'uint32_t port2=\d+;', f"uint32_t port2={args.port};", "port2"),
    ], "ConnectionsManager.cpp (DC address/port)")

    patch_file(tgnet / "Datacenter.cpp", [
        # Idempotent: match whatever port is currently there (20443 upstream,
        # or our port on re-runs against an already-patched tree). The
        # addresses->empty() context pins it to getCurrentPort's fallback.
        sub_required(r"(if \(addresses->empty\(\)\) \{\s*\n\s*return )\d+",
                     rf"\g<1>{args.port}", "fallback port"),
        rsa("Datacenter.cpp"),
    ], "Datacenter.cpp")

    patch_file(tgnet / "Datacenter.h", [
        sub_required(r"defaultPorts = new int32_t\[4\] \{-1, \d+, \d+, -1\}",
                     f"defaultPorts = new int32_t[4] {{-1, {args.port}, {args.port}, -1}}", "defaultPorts"),
    ], "Datacenter.h")

    patch_file(tgnet / "Handshake.cpp", [
        rsa("Handshake.cpp"),
        sub_required(r"serverPublicKeysFingerprints\.push_back\(0x[0-9a-fA-F]+\)",
                     f"serverPublicKeysFingerprints.push_back(0x{fp:016x})", "fingerprint const"),
    ], "Handshake.cpp")

    patch_file(tgnet / "ConnectionsManagerEngine.cpp", [
        rsa("ConnectionsManagerEngine.cpp"),
    ], "ConnectionsManagerEngine.cpp")

    if args.package:
        patch_file(root / "gradle.properties", [
            sub_required(r"^APP_PACKAGE=.*$", f"APP_PACKAGE={args.package}", "APP_PACKAGE"),
        ], "gradle.properties")

        # google-services plugin validates package_name against applicationId
        # (APP_PACKAGE + ".web" suffix for the standalone variant). Remap every
        # client package_name by suffix (.web/.beta/plain) so dummy or real
        # google-services.json keeps working after a package rename. Idempotent.
        def remap_google_services(text, path_label):
            def repl(m):
                current = m.group(2)
                if current.endswith(".web"):
                    new = args.package + ".web"
                elif current.endswith(".beta"):
                    new = args.package + ".beta"
                else:
                    new = args.package
                return f'{m.group(1)}"{new}"'
            new_text, n = re.subn(r'("package_name":\s*)"([^"]+)"', repl, text)
            if n == 0:
                raise SystemExit(f"patch_android: no package_name in {path_label}")
            print(f"  {path_label}: {n} package_name(s) remapped")
            return new_text

        for gs_rel in ("TMessagesProj_AppStandalone/google-services.json",
                       "TMessagesProj/google-services.json"):
            gs_path = root / gs_rel
            if gs_path.exists():
                patch_file(gs_path, [lambda t, lbl=gs_rel: remap_google_services(t, lbl)], gs_rel)

    if args.app_name:
        strings = root / "TMessagesProj/src/main/res/values/strings.xml"
        escaped = args.app_name.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        patch_file(strings, [
            sub_required(r'<string name="AppName">[^<]*</string>',
                         f'<string name="AppName">{escaped}</string>', "AppName"),
        ], "strings.xml")

    if args.api_id is not None or args.api_hash:
        build_vars = root / "TMessagesProj/src/main/java/org/telegram/messenger/BuildVars.java"
        transforms = []
        if args.api_id is not None:
            transforms.append(sub_required(r"public static int APP_ID = \d+;",
                                             f"public static int APP_ID = {args.api_id};", "APP_ID"))
        if args.api_hash:
            transforms.append(sub_required(r'public static String APP_HASH = "[^"]*";',
                                             f'public static String APP_HASH = "{args.api_hash}";', "APP_HASH"))
        patch_file(build_vars, transforms, "BuildVars.java")

    print("done. Review with: git -C", root, "diff")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
