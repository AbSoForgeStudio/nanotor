"""
Password tools: generator, strength analyzer, and breach (HIBP) checker.
All logic is local (except breach check which uses the Have I Been Pwned
k-anonymity API - passwords are NEVER sent, only a hash prefix).
"""

import re
import secrets
import string
import hashlib

import requests

# ---------------------------------------------------------------------------
# Password Generator
# ---------------------------------------------------------------------------

COMMON_PASSWORDS = {
    "password", "123456", "12345678", "123456789", "12345", "qwerty",
    "abc123", "password1", "admin", "letmein", "welcome", "monkey",
    "dragon", "football", "baseball", "iloveyou", "trustno1", "sunshine",
    "princess", "shadow", "superman", "michael", "ninja", "hello",
    "passw0rd", "qwerty123", "1q2w3e4r", "123123", "111111", "000000",
    "admin123", "root", "toor", "test", "guest", "changeme",
}


def generate_password(
    length=16,
    upper=True,
    lower=True,
    digits=True,
    symbols=True,
    exclude="",
    count=1,
):
    """Generate one or more cryptographically-secure random passwords."""
    count = max(1, min(int(count or 1), 20))
    length = max(4, min(int(length or 16), 128))

    pools = []
    if upper:
        pools.append(string.ascii_uppercase)
    if lower:
        pools.append(string.ascii_lowercase)
    if digits:
        pools.append(string.digits)
    if symbols:
        pools.append(string.punctuation)

    if exclude:
        pools = ["".join(c for c in p if c not in exclude) for p in pools]

    pools = [p for p in pools if p]
    if not pools:
        pools = [string.ascii_letters + string.digits]

    passwords = []
    for _ in range(count):
        # ensure at least one char from each chosen pool when possible
        chars = []
        for p in pools:
            chars.append(secrets.choice(p))
        remaining = length - len(chars)
        all_chars = "".join(pools)
        if remaining > 0:
            chars.extend(secrets.choice(all_chars) for _ in range(remaining))
        else:
            chars = chars[:length]
        secrets.SystemRandom().shuffle(chars)
        passwords.append("".join(chars))

    return passwords


# ---------------------------------------------------------------------------
# Password Strength Analyzer
# ---------------------------------------------------------------------------

def analyze_strength(password: str) -> dict:
    """Return a detailed strength analysis with entropy and pattern checks."""
    if not password:
        return {"score": 0, "level": "Empty", "verdict": "Enter a password to analyze.",
                "entropy": 0, "checks": [], "suggestions": []}

    length = len(password)
    has_lower = bool(re.search(r"[a-z]", password))
    has_upper = bool(re.search(r"[A-Z]", password))
    has_digit = bool(re.search(r"\d", password))
    has_symbol = bool(re.search(r"[^A-Za-z0-9]", password))
    has_space = " " in password

    pool_size = 0
    if has_lower:
        pool_size += 26
    if has_upper:
        pool_size += 26
    if has_digit:
        pool_size += 10
    if has_symbol:
        pool_size += 33
    if has_space:
        pool_size += 1
    if pool_size == 0:
        pool_size = 1

    entropy = length * (pool_size.bit_length() - 1) if length else 0
    # more accurate: length * log2(pool_size)
    import math
    entropy = round(length * math.log2(pool_size), 1)

    checks = []
    suggestions = []

    checks.append(("Length ≥ 12", length >= 12, f"Current: {length} characters"))
    if length < 8:
        suggestions.append("Use at least 8 characters (12+ is recommended).")
    if length < 12:
        suggestions.append("Aim for 12+ characters - length matters most.")
    if not has_lower:
        checks.append(("Lowercase letters", False, "Add lowercase (a-z)"))
    if not has_upper:
        checks.append(("Uppercase letters", False, "Add uppercase (A-Z)"))
    if not has_digit:
        checks.append(("Digits", False, "Add numbers (0-9)"))
    if not has_symbol:
        checks.append(("Special symbols", False, "Add symbols (!@#$...)"))

    lower_pass = password.lower()
    if lower_pass in COMMON_PASSWORDS:
        checks.append(("Not a common password", False, "This is a widely-known password"))
        suggestions.append("Never use this password - it is in every wordlist.")
    else:
        checks.append(("Not a common password", True, "Not found in common list"))

    if re.search(r"(.)\1{3,}", password):
        checks.append(("No repeated characters", False, "4+ identical characters in a row"))
        suggestions.append("Avoid repeating the same character 4+ times.")
    else:
        checks.append(("No repeated characters", True, ""))

    if re.search(r"(?:abc|bcd|qwe|xyz|123|234|456|789)", lower_pass):
        checks.append(("No sequential patterns", False, "Contains keyboard/number sequences"))
        suggestions.append("Avoid sequences like 'abc', '123', 'qwerty'.")
    else:
        checks.append(("No sequential patterns", True, ""))

    if re.search(r"[a-zA-Z0-9]{1,3}[!@#$%^&*]$", password) and length >= 6:
        suggestions.append("Don't just append one symbol at the end - mix symbols throughout.")

    passed = sum(1 for _, ok, _ in checks if ok)
    ratio = passed / len(checks) if checks else 0

    # Score 0-100
    if entropy >= 100:
        score = 95
    elif entropy >= 75:
        score = 85
    elif entropy >= 60:
        score = 70
    elif entropy >= 45:
        score = 55
    elif entropy >= 30:
        score = 40
    else:
        score = 25

    score = int(score * (0.6 + 0.4 * ratio))
    score = max(0, min(100, score))

    if score >= 85:
        level = "Very Strong"
    elif score >= 65:
        level = "Strong"
    elif score >= 45:
        level = "Fair"
    elif score >= 25:
        level = "Weak"
    else:
        level = "Very Weak"

    verdict = {
        "Very Weak": "Instantly crackable - do NOT use this anywhere.",
        "Weak": "Can be cracked quickly. Improve it now.",
        "Fair": "Acceptable for low-value accounts only.",
        "Strong": "Good password. Solid for most accounts.",
        "Very Strong": "Excellent! This password will take centuries to brute-force.",
    }[level]

    return {
        "score": score,
        "level": level,
        "verdict": verdict,
        "entropy": entropy,
        "length": length,
        "checks": [{"label": c[0], "passed": c[1], "note": c[2]} for c in checks],
        "suggestions": suggestions,
    }


# ---------------------------------------------------------------------------
# Breach Check (Have I Been Pwned - k-anonymity)
# ---------------------------------------------------------------------------

def check_breach(password: str, timeout=10) -> dict:
    """Check if a password appears in known data breaches.

    Uses the HIBP Range API: only the first 5 hex chars of the SHA-1 hash
    are sent to the server - the full password/hash never leaves your machine.
    """
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]

    try:
        resp = requests.get(
            f"https://api.pwnedpasswords.com/range/{prefix}",
            timeout=timeout,
            headers={"User-Agent": "NanoTor-Lab"},
        )
        resp.raise_for_status()
    except Exception as exc:
        return {"ok": False, "error": f"Could not reach breach API: {exc}"}

    count = 0
    for line in resp.text.splitlines():
        if ":" in line:
            hash_suffix, times = line.split(":", 1)
            if hash_suffix.strip().upper() == suffix:
                count = int(times.strip())
                break

    if count == 0:
        return {
            "ok": True,
            "breached": False,
            "count": 0,
            "message": "No match found. This password has NOT been seen in any known breach. Nice!",
        }
    return {
        "ok": True,
        "breached": True,
        "count": count,
        "message": f"Breached! This password was found {count:,} time(s) in known data breaches. Change it immediately everywhere.",
    }
