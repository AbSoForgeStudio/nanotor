"""
Educational hash cracker: dictionary attack against weak password hashes.
Demonstrates why strong, salted, slow hashing (bcrypt/argon2) is essential.
Only works offline against weak, unsalted hashes - by design.
"""

import hashlib

from .helpers import load_lines


MUTATION_RULES = [
    lambda w: w,                       # as-is
    lambda w: w.capitalize(),
    lambda w: w.upper(),
    lambda w: w + "1",
    lambda w: w + "123",
    lambda w: w + "2026",
    lambda w: w + "!",
    lambda w: w + "@",
    lambda w: "a" + w,
    lambda w: "admin" + w,
]


def crack_hash(target: str, algorithm: str, extra_words: list = None, max_attempts: int = 500000) -> dict:
    """Try each word in the wordlist (and simple mutations) against `target`."""
    target = (target or "").strip().lower()
    algorithm = (algorithm or "sha256").lower()

    supported = {"md5", "sha1", "sha224", "sha256", "sha384", "sha512",
                 "sha3_256", "sha3_512"}
    if algorithm not in supported:
        return {"error": f"Unsupported algorithm '{algorithm}'. Use one of: {', '.join(sorted(supported))}"}

    words = load_lines("wordlist.txt")
    if extra_words:
        extra_words = [w for w in extra_words if w.strip()]
        if len(extra_words) > 5000:
            extra_words = extra_words[:5000]
        words = list(dict.fromkeys(extra_words)) + words

    if not words:
        return {"error": "No wordlist available."}

    def hash_of(word):
        if algorithm == "md5":
            return hashlib.md5(word.encode("utf-8")).hexdigest()
        if algorithm == "sha1":
            return hashlib.sha1(word.encode("utf-8")).hexdigest()
        if algorithm == "sha224":
            return hashlib.sha224(word.encode("utf-8")).hexdigest()
        if algorithm == "sha256":
            return hashlib.sha256(word.encode("utf-8")).hexdigest()
        if algorithm == "sha384":
            return hashlib.sha384(word.encode("utf-8")).hexdigest()
        if algorithm == "sha512":
            return hashlib.sha512(word.encode("utf-8")).hexdigest()
        if algorithm == "sha3_256":
            return hashlib.sha3_256(word.encode("utf-8")).hexdigest()
        if algorithm == "sha3_512":
            return hashlib.sha3_512(word.encode("utf-8")).hexdigest()

    attempts = 0
    for word in words:
        for rule in MUTATION_RULES:
            candidate = rule(word)
            attempts += 1
            if attempts > max_attempts:
                return {"error": "Reached attempt limit without finding the password."}
            if hash_of(candidate) == target:
                return {
                    "cracked": True,
                    "password": candidate,
                    "attempts": attempts,
                    "wordlist": "built-in (wordlist.txt) + custom words",
                    "note": "This hash was cracked because it uses a WEAK, UNSALTED algorithm and a common password.",
                }
    return {
        "cracked": False,
        "attempts": attempts,
        "wordlist": "built-in + custom",
        "note": "Not found in the wordlist. Try a larger wordlist (rockyou.txt) - or better, the password is strong!",
    }
