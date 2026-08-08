"""
Hashing tools: generate hashes for text and identify unknown hash types.
"""

import hashlib
import re

try:
    import bcrypt
except ImportError:  # pragma: no cover
    bcrypt = None

try:
    from cryptography.hazmat.primitives import hashes as _c_hashes
    _HAVE_CRYPTO = True
except ImportError:  # pragma: no cover
    _HAVE_CRYPTO = False


HASH_ALGORITHMS = {
    "MD5": hashlib.md5,
    "SHA-1": hashlib.sha1,
    "SHA-224": hashlib.sha224,
    "SHA-256": hashlib.sha256,
    "SHA-384": hashlib.sha384,
    "SHA-512": hashlib.sha512,
    "SHA3-224": hashlib.sha3_224,
    "SHA3-256": hashlib.sha3_256,
    "SHA3-384": hashlib.sha3_384,
    "SHA3-512": hashlib.sha3_512,
    "BLAKE2b": hashlib.blake2b,
    "BLAKE2s": hashlib.blake2s,
}

SPECIAL_ALGORITHMS = ["bcrypt", "bcrypt-check", "hmac-sha256", "hmac-sha1"]


def hash_text(text: str, algo: str, secret: str = "") -> dict:
    """Generate a hash of `text` using the requested algorithm."""
    data = text.encode("utf-8")
    algo = (algo or "").lower()

    if algo in ("md5", "sha1", "sha224", "sha256", "sha384", "sha512",
                "sha3_224", "sha3_256", "sha3_384", "sha3_512",
                "blake2b", "blake2s"):
        fn = HASH_ALGORITHMS[{
            "sha1": "SHA-1", "sha224": "SHA-224", "sha256": "SHA-256",
            "sha384": "SHA-384", "sha512": "SHA-512",
            "sha3_224": "SHA3-224", "sha3_256": "SHA3-256",
            "sha3_384": "SHA3-384", "sha3_512": "SHA3-512",
            "blake2b": "BLAKE2b", "blake2s": "BLAKE2s",
        }.get(algo, algo.upper())]
        digest = fn(data).hexdigest()
        return {"result": digest, "type": algo.upper()}

    if algo == "bcrypt":
        if bcrypt is None:
            return {"error": "bcrypt package is not installed."}
        salt = bcrypt.gensalt(rounds=10)
        out = bcrypt.hashpw(data, salt).decode("utf-8")
        return {"result": out, "type": "bcrypt"}

    if algo == "bcrypt-check":
        if bcrypt is None:
            return {"error": "bcrypt package is not installed."}
        try:
            valid = bcrypt.checkpw(data, secret.encode("utf-8"))
            return {"result": "MATCH - password is correct" if valid else "NO MATCH - password is incorrect",
                    "valid": valid}
        except (ValueError, TypeError):
            return {"error": "Invalid bcrypt hash provided."}

    if algo == "hmac-sha256":
        key = secret.encode("utf-8") if secret else b"nanotor"
        import hmac
        digest = hmac.new(key, data, hashlib.sha256).hexdigest()
        return {"result": digest, "type": "HMAC-SHA256"}

    if algo == "hmac-sha1":
        key = secret.encode("utf-8") if secret else b"nanotor"
        import hmac
        digest = hmac.new(key, data, hashlib.sha1).hexdigest()
        return {"result": digest, "type": "HMAC-SHA1"}

    return {"error": f"Unknown algorithm: {algo}"}


def identify_hash(h: str) -> dict:
    """Best-effort identification of an unknown hash based on its format."""
    h = (h or "").strip()
    if not h:
        return {"error": "Enter a hash value to identify."}

    length = len(h)
    lower = h.islower() and h.isalpha() and h.isalnum()
    hex_chars = all(c in "0123456789abcdef" for c in h.lower())
    upper_hex = all(c in "0123456789ABCDEF" for c in h)

    candidates = []
    if hex_chars or upper_hex:
        if length == 32:
            candidates.append("MD5")
        if length == 40:
            candidates.append("SHA-1")
        if length == 56:
            candidates.append("SHA-224")
        if length == 64:
            candidates.append("SHA-256")
        if length == 96:
            candidates.append("SHA-384")
        if length == 128:
            candidates.append("SHA-512")
        if length == 16:
            candidates.append("MySQL OLD PASSWORD / NTLM (possible)")
        if length == 48:
            candidates.append("SHA3-192 (possible)")
    elif h.startswith("$2a$") or h.startswith("$2b$") or h.startswith("$2y$"):
        candidates.append("bcrypt")
        return {"identified": "bcrypt",
                "notes": "bcrypt password hash. Very slow to crack - dictionary attacks only.",
                "confidence": "high"}
    elif h.startswith("$1$"):
        candidates.append("MD5 crypt ($1$)")
    elif h.startswith("$5$"):
        candidates.append("SHA-256 crypt ($5$)")
    elif h.startswith("$6$"):
        candidates.append("SHA-512 crypt ($6$)")
    elif re.fullmatch(r"[a-f0-9]{20}", h.lower()):
        candidates.append("SHA-1 (MySQL 4.1 old password, possible)")
    elif h.isdigit() and length == 16:
        candidates.append("MySQL OLD PASSWORD (possible)")

    if not candidates:
        candidates = ["Unknown / custom format"]

    return {
        "identified": candidates[0],
        "alternates": candidates[1:],
        "confidence": "high" if candidates[0] != "Unknown / custom format" else "low",
        "notes": (
            "Length and character-set fingerprint only. Verify with a real tool."
        ),
    }
