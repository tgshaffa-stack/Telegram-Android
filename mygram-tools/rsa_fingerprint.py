#!/usr/bin/env python3
"""MTProto RSA key fingerprint, exactly as gotd/td crypto.RSAFingerprint:

    buf  = TL(n) + TL(e)          # bare TL `string` encoding of both, see core.telegram.org/mtproto/auth_key#dh-exchange-initiation
    fp   = int64_le( SHA1(buf)[12:20] )

Usage:
    rsa_fingerprint.py <public-key.pem>     # prints hex fingerprint (0x...), decimal, and the C-literal form

Accepts both "-----BEGIN RSA PUBLIC KEY-----" (PKCS#1) and
"-----BEGIN PUBLIC KEY-----" (SPKI). Pure stdlib: parses just enough DER
to extract (n, e). Verified against:
  * gotd td test vector            -> 0x1a8feb82ceb73975
  * Telegram production key        -> 0xd09d1d85de64fd85 (constant in upstream Handshake.cpp)
  * loyldg/mytelegram-android key  -> 0xce27f5081215bda4 (same repo's Handshake.cpp)
  * gramsrv published test key     -> 0x9dbe5a4c45febeff
"""
import base64
import hashlib
import struct
import sys


def _read_len(data: bytes, i: int):
    first = data[i]
    i += 1
    if first < 0x80:
        return first, i
    n = first & 0x7F
    return int.from_bytes(data[i:i + n], "big"), i + n


def _read_tlv(data: bytes, i: int):
    """Return (tag, content_bytes, next_index)."""
    tag = data[i]
    i += 1
    if tag & 0x1F == 0x1F:  # multi-byte tag, not expected here
        while data[i] & 0x80:
            i += 1
        i += 1
    length, i = _read_len(data, i)
    return tag, data[i:i + length], i + length


def _int_bytes(content: bytes) -> bytes:
    """DER INTEGER -> big-endian unsigned bytes without sign padding (Go big.Int.Bytes())."""
    return content.lstrip(b"\x00") or b"\x00"


def parse_rsa_public_key(pem: str):
    body = "".join(line.strip() for line in pem.splitlines() if "---" not in line)
    der = base64.b64decode(body)
    tag, seq, _ = _read_tlv(der, 0)
    assert tag == 0x30, f"expected SEQUENCE, got {tag:#x}"
    if "BEGIN RSA PUBLIC KEY" in pem:
        pkcs1 = seq
    else:  # SPKI: SEQ { SEQ {OID, NULL}, BIT STRING }
        _, _, j = _read_tlv(seq, 0)
        tag, bitstr, _ = _read_tlv(seq, j)
        assert tag == 0x03, f"expected BIT STRING, got {tag:#x}"
        assert bitstr[0] == 0, "unexpected non-zero BIT STRING padding"
        _, pkcs1, _ = _read_tlv(bitstr[1:], 0)  # unwrap inner SEQUENCE
    tag, n, j = _read_tlv(pkcs1, 0)
    assert tag == 0x02
    tag2, e, _ = _read_tlv(pkcs1, j)
    assert tag2 == 0x02
    return _int_bytes(n), _int_bytes(e)


def tl_bytes(data: bytes) -> bytes:
    length = len(data)
    if length < 254:
        out = bytes([length]) + data
    else:
        out = bytes([254, length & 0xFF, (length >> 8) & 0xFF, (length >> 16) & 0xFF]) + data
    return out + b"\x00" * ((-len(out)) % 4)


def fingerprint(pem: str) -> int:
    n, e = parse_rsa_public_key(pem)
    digest = hashlib.sha1(tl_bytes(n) + tl_bytes(e)).digest()
    return struct.unpack("<Q", digest[12:20])[0]


def pem_lines(pem: str):
    """Base64 body lines of a PEM block, re-wrapped at 64 chars."""
    body = "".join(line.strip() for line in pem.splitlines() if "---" not in line)
    return [body[i:i + 64] for i in range(0, len(body), 64)]


def c_string_literals(pem: str) -> str:
    """Render PEM as concatenated C string literals like the ones in tgnet sources."""
    parts = ['"-----BEGIN RSA PUBLIC KEY-----\\n"']
    parts += [f'"{line}\\n"' for line in pem_lines(pem)]
    parts.append('"-----END RSA PUBLIC KEY-----"')
    return " ".join(parts)


def main(argv):
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    pem = open(argv[1]).read()
    value = fingerprint(pem)
    print(f"fingerprint: 0x{value:016x}")
    print(f"decimal (int64): {struct.unpack('<q', struct.pack('<Q', value))[0]}")
    print("C literal:    ", c_string_literals(pem))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
