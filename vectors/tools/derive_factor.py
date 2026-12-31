#!/usr/bin/env python3
"""Derive the factor-derived case families: one-time codes from the RFC 6238 seeds pinned in this directory,
recovery codes from the symbol table of Crockford's Base 32 and the text form of ident-factor's `RecoveryCode`.

usage: python3 -I derive_factor.py <vectors-dir> <out-dir>
reads rfc4226/hotp.json and rfc6238/totp.json; writes <out-dir>/factor-derived/{totp,recovery}.json.
Codes are computed per RFC 4226 5.3 and RFC 6238 4 and cross-checked against every upstream value first.
A recovery code is one 120-bit number written in 24 base-32 digits; each is cross-checked against the RFC 4648 encoder of
the Python library, its alphabet replaced.
`expect.kind` is set for Replayed, the refusal of a code used twice (RFC 6238 5.2), and for every refused
recovery code, whose kinds `RecoveryCode::parse` names.
Licence of this script: MIT OR Apache-2.0.
"""
import base64, hashlib, hmac, json, os, struct, sys

V, OUT = sys.argv[1], sys.argv[2]
load = lambda p: json.load(open(os.path.join(V, p), encoding="utf-8"))


def hotp(secret_hex, counter, digits, alg="sha1"):
    mac = hmac.new(bytes.fromhex(secret_hex), struct.pack(">Q", counter), getattr(hashlib, alg)).digest()
    o = mac[-1] & 0x0F
    return str((struct.unpack(">I", mac[o : o + 4])[0] & 0x7FFFFFFF) % 10**digits).zfill(digits)


up_h = load("rfc4226/hotp.json")["cases"]
for c in up_h:
    assert hotp(c["secret"], c["counter"], c["digits"]) == c["expect"]["out"], c["id"]
up_t = [c for c in load("rfc6238/totp.json")["cases"] if c["id"].startswith("b-")]
for c in up_t:
    assert hotp(c["secret"], c["time"] // c["step"], c["digits"], c["alg"]) == c["code"], c["id"]
SEED = {c["alg"]: c["secret"] for c in up_t}
OK, NO = {"ok": True}, {"ok": False}
REPLAYED = {"ok": False, "kind": "Replayed"}


def totp():
    out = []

    def t(cid, spec, expect, alg="sha1", digits=8, time=1111111109, code_step=None, code=None, skew=1, last=None):
        s = time // 30
        code = code if code is not None else hotp(SEED[alg], s if code_step is None else code_step, digits, alg)
        e = dict(expect, step=code_step if code_step is not None else s) if expect.get("ok") else expect
        out.append({"id": cid, "op": "totp", "secret": SEED[alg], "alg": alg, "digits": digits, "step": 30, "time": time,
                    "window": skew, "last_step": last, "code": code, "spec": spec, "expect": e})

    S = 1111111109 // 30
    t("current-step", "RFC 6238 4.2", OK)
    t("skew-one-previous-step", "RFC 6238 5.2 (one step of delay allowed)", OK, code_step=S - 1)
    t("skew-one-next-step", "RFC 6238 5.2 and 6 (drift)", OK, code_step=S + 1)
    t("skew-one-two-back", "RFC 6238 5.2", NO, code_step=S - 2)
    t("skew-one-two-ahead", "RFC 6238 5.2", NO, code_step=S + 2)
    t("skew-none-previous-step", "RFC 6238 5.2", NO, code_step=S - 1, skew=0)
    t("skew-none-next-step", "RFC 6238 5.2", NO, code_step=S + 1, skew=0)
    t("replay-same-step", "RFC 6238 5.2 (MUST NOT accept the second attempt of the same OTP)", REPLAYED, last=S)
    t("replay-older-step-in-window", "RFC 6238 5.2, read strictly (a step at or below last is Replayed)", REPLAYED, code_step=S - 1, last=S)
    t("newer-step-after-last", "RFC 6238 5.2", OK, code_step=S + 1, last=S)
    t("current-after-previous-last", "RFC 6238 5.2", OK, last=S - 1)
    t("last-ahead-of-clock", "RFC 6238 5.2, read strictly (a stored step after the current one still bars it)", REPLAYED, last=S + 1)
    t("step-start-boundary", "RFC 6238 4.2 (T = floor((now - T0) / X))", OK, time=S * 30)
    t("step-end-boundary", "RFC 6238 4.2", OK, time=S * 30 + 29)
    t("t59-at-t60-skew-none", "RFC 6238 4.2 and appendix B (59 and 60 are different steps)", NO, time=60, code_step=1, skew=0)
    t("t59-at-t60-skew-one", "RFC 6238 5.2", OK, time=60, code_step=1)
    t("sha256-replay", "RFC 6238 1.2 and 5.2", REPLAYED, alg="sha256", last=S)
    t("sha512-replay", "RFC 6238 1.2 and 5.2", REPLAYED, alg="sha512", last=S)
    # six digits: find the first step from S whose code starts with 0, so leading zeros are kept (RFC 4226 5.3)
    z = next(n for n in range(S, S + 10000) if hotp(SEED["sha1"], n, 6).startswith("0"))
    t("six-digit-leading-zero", "RFC 4226 5.3 (the value is zero-padded to Digit digits)", OK, digits=6, time=z * 30)
    t("six-digit-leading-zero-stripped", "RFC 4226 5.3", NO, digits=6, time=z * 30, code=hotp(SEED["sha1"], z, 6).lstrip("0"))
    t("eight-digit-code-for-six", "RFC 4226 5.3 (Digit is fixed per key)", NO, digits=6, code=hotp(SEED["sha1"], S, 8))
    t("non-digit-code", "RFC 4226 5.3 (decimal digits)", NO, code="9428708a")
    t("code-with-space", "RFC 4226 5.3", NO, code=" " + hotp(SEED["sha1"], S, 8)[1:])
    return out


# Crockford's Base 32, the table's "Encode Symbol" column in order of value, and its "Decode Symbol" column
ENCODE = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
DECODE = {s: v for v, e in enumerate(ENCODE) for s in {e, e.lower()}} | {s: 0 for s in "Oo"} | {s: 1 for s in "IiLl"}
RFC4648 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
CODE_BYTES, SYMBOLS, MAX_TEXT = 15, 24, 64


def shown(code):
    n = int.from_bytes(code, "big")
    text = "".join(ENCODE[n // 32**i % 32] for i in reversed(range(SYMBOLS)))
    assert len(code) == CODE_BYTES and text == base64.b32encode(code).decode().translate(str.maketrans(RFC4648, ENCODE))
    return "-".join(text[i : i + 6] for i in range(0, SYMBOLS, 6))


def read(text):
    """The 15 bytes a text stands for, or the kind of its refusal."""
    if len(text.encode()) > MAX_TEXT:
        return "TooLarge"
    symbols = [c for c in text if c not in "- "]
    if len(symbols) != SYMBOLS or any(c not in DECODE for c in symbols):
        return "Malformed"
    return sum(DECODE[c] * 32**i for i, c in enumerate(reversed(symbols))).to_bytes(CODE_BYTES, "big")


def recovery():
    out = []

    def d(cid, code):
        text = shown(code)
        assert read(text) == code, cid
        out.append({"id": cid, "op": "recovery_display", "bytes": code.hex(), "spec": "Crockford Base 32, Encode Symbol; four groups of six",
                    "expect": {"ok": True, "text": text, "sha256": hashlib.sha256(code).hexdigest()}})

    def p(cid, spec, text, want):
        got = read(text)
        assert got == want, (cid, got)
        e = {"ok": False, "kind": got} if isinstance(got, str) else {"ok": True, "text": shown(got), "sha256": hashlib.sha256(got).hexdigest()}
        out.append({"id": cid, "op": "recovery_parse", "text": text, "spec": spec, "expect": e})

    ramp = bytes(range(1, 16))
    d("display-zero", bytes(15))
    d("display-ones", b"\xff" * 15)
    d("display-ramp", ramp)
    d("display-first-bit", b"\x80" + bytes(14))
    d("display-last-bit", bytes(14) + b"\x01")
    for v in range(32):
        d(f"display-symbol-{v:02}", sum(v * 32**i for i in range(SYMBOLS)).to_bytes(15, "big"))
    for i in range(8):
        d(f"display-sample-{i}", hashlib.sha256(b"ident-factor recovery %d" % i).digest()[:15])

    text = shown(ramp)
    bare = text.replace("-", "")
    lower, sep, alias = "ignores case", "ignores - and spaces", "Crockford Base 32, Decode Symbol"
    p("parse-shown", "reads the shown text back", text, ramp)
    p("parse-lower-case", lower, text.lower(), ramp)
    p("parse-mixed-case", lower, "".join(c.lower() if i % 2 else c for i, c in enumerate(text)), ramp)
    p("parse-no-separator", sep, bare, ramp)
    p("parse-spaces", sep, text.replace("-", " "), ramp)
    p("parse-separator-at-both-ends", sep, f"- {bare} -", ramp)
    p("parse-separator-after-each-symbol", sep, "-".join(bare), ramp)
    for a, v in [("I", 1), ("i", 1), ("L", 1), ("l", 1), ("O", 0), ("o", 0)]:
        name = f"{'upper' if a.isupper() else 'lower'}-{a.lower()}"
        p(f"parse-{name}-everywhere", alias, a * 24, sum(v * 32**i for i in range(24)).to_bytes(15, "big"))
        p(f"parse-{name}-for-{v}", alias, text.replace(str(v), a), ramp)
    p("parse-64-bytes", "TooLarge over 64 bytes", bare + "-" * 40, ramp)

    size, count, table = "TooLarge over 64 bytes", "Malformed unless 24 symbols remain", "Crockford Base 32, Decode Symbol (not in the table)"
    p("parse-65-bytes", size, bare + "-" * 41, "TooLarge")
    p("parse-65-symbols", size, "0" * 65, "TooLarge")
    p("parse-66-bytes-in-33-characters", size, "\u00e9" * 33, "TooLarge")
    p("parse-64-bytes-in-32-characters", table, "\u00e9" * 32, "Malformed")
    p("parse-64-symbols", count, "0" * 64, "Malformed")
    p("parse-empty", count, "", "Malformed")
    p("parse-separators-only", count, "- - -", "Malformed")
    p("parse-23-symbols", count, text[:-1], "Malformed")
    p("parse-25-symbols", count, text + "0", "Malformed")
    for name, c in [("upper-u", "U"), ("lower-u", "u"), ("star", "*"), ("tilde", "~"), ("dollar", "$"), ("equals", "="),
                    ("underscore", "_"), ("tab", "\t"), ("line-feed", "\n"), ("nul", "\0"), ("no-break-space", "\u00a0"),
                    ("en-dash", "\u2013"), ("kelvin-sign", "\u212a"), ("dotless-i", "\u0131"), ("fullwidth-zero", "\uff10")]:
        p(f"parse-{name}-as-symbol", table, text[:-1] + c, "Malformed")
        p(f"parse-{name}-added", table, text + c, "Malformed")
    return out


def write(name, source, cases):
    p = os.path.join(OUT, "factor-derived", name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    assert len({c["id"] for c in cases}) == len(cases)
    with open(p, "w", encoding="utf-8") as fh:
        json.dump({"source": source, "cases": cases}, fh, indent=1)
        fh.write("\n")


write("totp.json", "TOTP window, skew and replay; derived by tools/derive_factor.py from the RFC 6238 appendix B seeds (step 30, T0 0); `step` on success is the matched step", totp())
write("recovery.json", "Recovery codes; derived by tools/derive_factor.py from the symbol table of Crockford's Base 32 and the text form of ident-factor's `RecoveryCode`; `text` on success is the code as shown, `sha256` the digest of its 15 bytes", recovery())
