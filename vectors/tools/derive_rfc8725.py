#!/usr/bin/env python3
"""Derive the rfc8725-derived case family: signatures and MACs that are valid under a header `alg` other than the one of
the key record (RFC 8725 3.1, RFC 7515 4.1.1), and one valid token for each type of key.

usage: python3 -I derive_rfc8725.py <out-dir>
writes <out-dir>/rfc8725-derived/jws-alg.json.
The keys are for these tests alone: each comes from a label in this file, so everybody has the private halves.
Deterministic: ECDSA takes its k from RFC 6979 3.2, checked against RFC 6979 A.2.5, and RSASSA-PKCS1-v1_5 has none.
Licence of this script: MIT OR Apache-2.0.
"""
import base64, hashlib, hmac, json, math, os, sys

OUT = sys.argv[1]
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
big = lambda i: i.to_bytes((i.bit_length() + 7) // 8, "big")


def stream(label, size):
    return b"".join(hashlib.sha256(f"rfc8725-derived {label} {n}".encode()).digest() for n in range((size + 31) // 32))[:size]


# P-256 (SEC 2 2.4.2 / FIPS 186-4 D.1.2.3)
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296, 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0] and (p[1] + q[1]) % P == 0:
        return None
    l = (3 * p[0] * p[0] + A) * pow(2 * p[1], -1, P) if p == q else (q[1] - p[1]) * pow(q[0] - p[0], -1, P)
    x = (l * l - p[0] - q[0]) % P
    return x, (l * (p[0] - x) - p[1]) % P


def mul(k, p):
    r = None
    while k:
        if k & 1:
            r = add(r, p)
        p, k = add(p, p), k >> 1
    return r


def ecdsa(x, msg, alg):
    """r and s with `alg` as the hash of the message and of RFC 6979 3.2; only the leftmost 256 bits of a hash count."""
    mac = lambda k, m: hmac.new(k, m, alg).digest()
    e = int.from_bytes(hashlib.new(alg, msg).digest()[:32], "big")
    seed = x.to_bytes(32, "big") + (e % N).to_bytes(32, "big")
    size = hashlib.new(alg).digest_size
    v, k = b"\x01" * size, b"\x00" * size
    for sep in (b"\x00", b"\x01"):
        k = mac(k, v + sep + seed)
        v = mac(k, v)
    while True:
        v = mac(k, v)
        t = int.from_bytes(v[:32], "big")
        if 1 <= t < N:
            r = mul(t, G)[0] % N
            return r, pow(t, -1, N) * (e + r * x) % N
        k = mac(k, v + b"\x00")
        v = mac(k, v)


# RFC 6979 A.2.5: the signatures of "sample" with SHA-256 and SHA-384
X = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
assert ecdsa(X, b"sample", "sha256") == (0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716, 0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8)
assert ecdsa(X, b"sample", "sha384") == (0x0EAFEA039B20E9B42309FB1D89E213057CBF973DC0CFC8F129EDDDC800EF7719, 0x4861F0491E6998B9455193E34E7B0D284DDD7149A74B95B9261F13ABDE940954)


def is_prime(n):
    if any(n % p == 0 for p in (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)):
        return False
    s = ((n - 1) & -(n - 1)).bit_length() - 1
    for base in range(2, 42):  # Miller-Rabin
        y = pow(base, (n - 1) >> s, n)
        if y in (1, n - 1):
            continue
        for _ in range(s - 1):
            y = y * y % n
            if y == n - 1:
                break
        else:
            return False
    return True


def prime(label):
    # the two highest bits are set, so that the product of two has 2048 bits
    n = int.from_bytes(stream(label, 128), "big") | 3 << 1022 | 1
    while not (is_prime(n) and math.gcd(n - 1, E) == 1):
        n += 2
    return n


E = 65537
p, q = prime("RSA p"), prime("RSA q")
MODULUS = p * q
D = pow(E, -1, math.lcm(p - 1, q - 1))
assert MODULUS.bit_length() == 2048

SECRET = stream("HMAC", 32)
EC = int.from_bytes(stream("P-256", 32), "big") % N
POINT = mul(EC, G)
JWK = {
    "ES256": {"kty": "EC", "x": b64(POINT[0].to_bytes(32, "big")), "y": b64(POINT[1].to_bytes(32, "big")), "crv": "P-256"},
    "RS256": {"kty": "RSA", "n": b64(big(MODULUS)), "e": b64(big(E))},
    "HS256": {"kty": "oct", "k": b64(SECRET)},
}


def sign(alg, msg, secret=SECRET):
    sha = "sha" + alg[2:]
    if alg.startswith("HS"):
        return hmac.new(secret, msg, sha).digest()
    if alg.startswith("ES"):
        return b"".join(i.to_bytes(32, "big") for i in ecdsa(EC, msg, sha))
    # RFC 8017 9.2: the DigestInfo of SHA-256 and SHA-512
    info = bytes.fromhex({"sha256": "3031300d060960864801650304020105000420", "sha512": "3051300d060960864801650304020305000440"}[sha])
    info += hashlib.new(sha, msg).digest()
    block = b"\x00\x01" + b"\xff" * (256 - 3 - len(info)) + b"\x00" + info
    return pow(int.from_bytes(block, "big"), D, MODULUS).to_bytes(256, "big")


def der(tag, *parts):
    body = b"".join(parts)
    size = bytes([len(body)]) if len(body) < 128 else bytes([0x80 | len(big(len(body)))]) + big(len(body))
    return bytes([tag]) + size + body


def pem(label, body):
    text = base64.b64encode(body).decode()
    return "\n".join([f"-----BEGIN {label}-----", *(text[i : i + 64] for i in range(0, len(text), 64)), f"-----END {label}-----", ""]).encode()


def forms(alg):
    """The public key in every form that a verifier could take for the secret of an HMAC."""
    text = json.dumps(JWK[alg], separators=(",", ":")).encode()
    if alg == "ES256":
        point = b"\x04" + POINT[0].to_bytes(32, "big") + POINT[1].to_bytes(32, "big")
        # RFC 5480 2.1.1: id-ecPublicKey and secp256r1
        spki = der(0x30, bytes.fromhex("301306072a8648ce3d020106082a8648ce3d030107"), der(0x03, b"\x00", point))
        return {"jwk-json": text, "sec1-point": point, "spki-der": spki, "spki-pem": pem("PUBLIC KEY", spki)}
    pkcs1 = der(0x30, der(0x02, b"\x00", big(MODULUS)), der(0x02, big(E)))
    # RFC 3279 2.3.1: rsaEncryption
    spki = der(0x30, bytes.fromhex("300d06092a864886f70d0101010500"), der(0x03, b"\x00", pkcs1))
    return {"modulus": big(MODULUS), "jwk-json": text, "spki-der": spki, "spki-pem": pem("PUBLIC KEY", spki), "pkcs1-pem": pem("RSA PUBLIC KEY", pkcs1)}


PAYLOAD = b'{"iss":"ident","sub":"alg-vector","exp":4102444800}'
cases = []


def case(cid, key, header, signature, note):
    msg = (b64(json.dumps({"alg": header, "typ": "JWT"}, separators=(",", ":")).encode()) + "." + b64(PAYLOAD)).encode()
    expect = {"ok": True} if header == key else {"ok": False, "kind": "AlgMismatch"}
    cases.append({"id": cid, "op": "jws_verify", "alg": key, "jwk": JWK[key], "jws": f"{msg.decode()}.{b64(signature(msg))}", "expect": expect, "note": note})


OTHER = {"ES256": "ES384", "RS256": "RS512", "HS256": "HS384"}
for key in ("ES256", "RS256"):
    for form, secret in forms(key).items():
        case(f"{key.lower()}-key-hs256-header-mac-{form}", key, "HS256", lambda m: sign("HS256", m, secret), f"{key} key record, header HS256, valid HMAC keyed by the public key as {form}")
    other = OTHER[key]
    case(f"{key.lower()}-key-{other.lower()}-header-valid-sig", key, other, lambda m: sign(other, m), f"{key} key record, header {other}, valid {other} signature by the same key")
for other in ("ES256", "RS256"):
    case(f"hs256-key-{other.lower()}-header-valid-sig-other-key", "HS256", other, lambda m: sign(other, m), f"HS256 key record, header {other}, valid {other} signature by an unrelated key")
for key in OTHER:
    case(f"{key.lower()}-key-none-header-empty-sig", key, "none", lambda m: b"", f"{key} key record, header none, empty signature")
for key in OTHER:
    for header in (OTHER[key], "none"):
        case(f"{key.lower()}-key-{header}-header-sig-valid-under-key-alg", key, header, lambda m: sign(key, m), f"{key} key record, header {header}, signature valid under the key alg only")
for key in OTHER:
    case(f"{key.lower()}-control-valid", key, key, lambda m: sign(key, m), f"positive control: header {key}, valid {'MAC' if key == 'HS256' else 'signature'}")

SRC = "algorithm confusion (RFC 8725 section 3.1, RFC 7515 section 4.1.1); derived by tools/derive_rfc8725.py from test keys of its own: valid signatures under a header alg that differs from the key record alg, plus one positive control per key type"
os.makedirs(os.path.join(OUT, "rfc8725-derived"), exist_ok=True)
with open(os.path.join(OUT, "rfc8725-derived/jws-alg.json"), "w", encoding="utf-8") as f:
    json.dump({"source": SRC, "cases": cases}, f, indent=1)
    f.write("\n")
