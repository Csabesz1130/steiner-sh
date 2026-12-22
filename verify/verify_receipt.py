#!/usr/bin/env python3
"""Independent verifier for Steiner context receipts (`stnr-receipt-v1`).

Standard library only, and no code shared with Steiner: Ed25519 verification is written here from RFC 8032 and
the Merkle tree hash from RFC 6962 section 2.1. An auditor needs this file, the receipt, the signer's public key
obtained out of band, and optionally the leaves sidecar.

    verify_receipt.py RECEIPT.json --pubkey <64 hex chars> [--leaves RECEIPT.leaves.json]

What a valid receipt establishes: the holder of that key signed a statement that one session's records list the
definitions at these (artifact sha256, byte_start, byte_end) ranges, under the scope policy with the stated hash.
In v0.1.0 a range covers a whole definition even when only part of it was printed, and an exact lookup that found
no match can list the nearest definitions, so the list is not proof that their full text was shown. It does not
establish that nothing else read the file, or what a model did with what it was shown.

Receipt layout:
  {"body": {"version","session","created_unix","corpus_sha256","scope_policy_sha256","revealed":{"leaves","merkle_root"},
            "citations":{"checked","verified","out_of_scope"},"tokens":{...},"kid","pubkey"}, "signature": base64url}
  signature = Ed25519 over the body serialised as compact JSON in the order above.
  leaf      = SHA-256(0x00 || "stnr-leaf-v1" || artifact_sha256 (32 raw bytes) || start (u64 BE) || end (u64 BE))
  node      = SHA-256(0x01 || left || right), split at the largest power of two smaller than n (RFC 6962)
Exit status 0 only if everything that was checked holds.
"""
import argparse, base64, hashlib, json, sys

# ---- Ed25519 (RFC 8032, section 5.1), verification only
P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def _add(a, b):
    (x1, y1, z1, t1), (x2, y2, z2, t2) = a, b
    A, B = (y1 - x1) * (y2 - x2) % P, (y1 + x1) * (y2 + x2) % P
    C, Dd = 2 * t1 * t2 * D % P, 2 * z1 * z2 % P
    E, F, G, H = B - A, Dd - C, Dd + C, B + A
    return (E * F % P, G * H % P, F * G % P, E * H % P)


def _mul(s, p):
    q = (0, 1, 1, 0)
    while s:
        if s & 1:
            q = _add(q, p)
        p = _add(p, p)
        s >>= 1
    return q


def _decode(b):
    if len(b) != 32:
        return None
    y = int.from_bytes(b, "little")
    sign, y = y >> 255, y & ((1 << 255) - 1)
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P or (x == 0 and sign):
        return None
    if x & 1 != sign:
        x = P - x
    return (x, y, 1, x * y % P)


def _encode(p):
    x, y, z, _ = p
    zi = pow(z, P - 2, P)
    x, y = x * zi % P, y * zi % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


_BY = 4 * pow(5, P - 2, P) % P
_BX = _decode(_BY.to_bytes(32, "little"))[0]
BASE = (_BX, _BY, 1, _BX * _BY % P)


def ed25519_verify(public: bytes, message: bytes, signature: bytes) -> bool:
    if len(signature) != 64:
        return False
    a, r = _decode(public), _decode(signature[:32])
    s = int.from_bytes(signature[32:], "little")
    if a is None or r is None or s >= L:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(), "little") % L
    return _encode(_mul(s, BASE)) == _encode(_add(r, _mul(k, a)))


# ---- RFC 6962 Merkle tree hash
def leaf_hash(artifact_sha256_hex: str, start: int, end: int) -> bytes:
    return hashlib.sha256(b"\x00" + b"stnr-leaf-v1" + bytes.fromhex(artifact_sha256_hex) + start.to_bytes(8, "big") + end.to_bytes(8, "big")).digest()


def merkle_root(leaves: list) -> bytes:
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaves[0]
    k = 1
    while k * 2 < n:
        k *= 2
    return hashlib.sha256(b"\x01" + merkle_root(leaves[:k]) + merkle_root(leaves[k:])).digest()


def verify(receipt_text: str, pubkey_hex: str, leaves=None) -> dict:
    """Returns {"ok": bool, "checks": {...}, "body": {...}}; never raises on a malformed receipt."""
    checks = {}
    try:
        rc = json.loads(receipt_text)
        body, sig = rc["body"], base64.urlsafe_b64decode(rc["signature"] + "=" * (-len(rc["signature"]) % 4))
        pub = bytes.fromhex(pubkey_hex.strip())
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "checks": {"well_formed": False}, "error": f"{type(e).__name__}: {e}", "body": None}
    checks["well_formed"] = True
    checks["version"] = body.get("version") == "stnr-receipt-v1"
    checks["pubkey_is_the_trusted_key"] = body.get("pubkey") == pub.hex()
    message = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode()
    checks["signature"] = ed25519_verify(pub, message, sig)
    if leaves is not None:
        try:
            tuples = [(str(a), int(s), int(e)) for a, s, e in leaves]
            checks["leaves_sorted_and_distinct"] = tuples == sorted(set(tuples))
            checks["leaf_count"] = len(tuples) == body["revealed"]["leaves"]
            checks["merkle_root"] = merkle_root([leaf_hash(a, s, e) for a, s, e in tuples]).hex() == body["revealed"]["merkle_root"]
        except Exception:  # noqa: BLE001
            checks["merkle_root"] = False
    return {"ok": all(checks.values()), "checks": checks, "body": body}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("receipt")
    ap.add_argument("--pubkey", required=True, help="the signer's Ed25519 public key, 64 hex characters, obtained out of band")
    ap.add_argument("--leaves")
    a = ap.parse_args()
    r = verify(open(a.receipt, encoding="utf-8").read(), a.pubkey, json.load(open(a.leaves)) if a.leaves else None)
    for k, v in r["checks"].items():
        print(f"{'ok  ' if v else 'FAIL'} {k}")
    if r["ok"]:
        b = r["body"]
        print(f"receipt valid: session {b['session']!r}, {b['revealed']['leaves']} revealed ranges, {b['citations']['out_of_scope']} outside the policy, policy sha256 {b['scope_policy_sha256']}")
    else:
        print("receipt INVALID" + (": " + r["error"] if r.get("error") else ""))
    sys.exit(0 if r["ok"] else 1)


if __name__ == "__main__":
    main()
