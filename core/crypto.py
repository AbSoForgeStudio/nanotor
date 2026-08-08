"""
Crypto & encoding tools: classical ciphers, AES, and common encodings.
Everything runs locally on your machine.
"""

import base64
import binascii
import json
import os
import urllib.parse

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend

# ---------------------------------------------------------------------------
# Caesar Cipher
# ---------------------------------------------------------------------------

def caesar(text: str, shift: int, decrypt: bool = False) -> str:
    shift = int(shift) % 26
    if decrypt:
        shift = -shift
    out = []
    for ch in text:
        if ch.isalpha():
            base = ord("A") if ch.isupper() else ord("a")
            out.append(chr((ord(ch) - base + shift) % 26 + base))
        else:
            out.append(ch)
    return "".join(out)


# ---------------------------------------------------------------------------
# Vigenère Cipher
# ---------------------------------------------------------------------------

def vigenere(text: str, key: str, decrypt: bool = False) -> str:
    if not key:
        raise ValueError("Vigenère key is required.")
    key = "".join(c for c in key.upper() if c.isalpha())
    if not key:
        raise ValueError("Vigenère key must contain letters.")
    key_index = 0
    out = []
    for ch in text:
        if ch.isalpha():
            shift = ord(key[key_index % len(key)]) - ord("A")
            if decrypt:
                shift = -shift
            base = ord("A") if ch.isupper() else ord("a")
            out.append(chr((ord(ch) - base + shift) % 26 + base))
            key_index += 1
        else:
            out.append(ch)
    return "".join(out)


# ---------------------------------------------------------------------------
# AES-256-GCM with password-derived key (PBKDF2)
# ---------------------------------------------------------------------------

def aes_encrypt(plaintext: str, password: str) -> dict:
    if not password:
        raise ValueError("AES password/key is required.")
    salt = os.urandom(16)
    derived = _derive_key(password, salt)
    nonce = os.urandom(12)
    cipher = Cipher(algorithms.AES(derived), modes.GCM(nonce),
                    backend=default_backend()).encryptor()
    ct = cipher.update(plaintext.encode("utf-8")) + cipher.finalize()
    tag = cipher.tag
    return {
        "ciphertext": base64.b64encode(ct).decode("ascii"),
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "tag": base64.b64encode(tag).decode("ascii"),
        "combined": base64.b64encode(
            salt + nonce + tag + ct
        ).decode("ascii"),
    }


def aes_decrypt(combined: str, password: str) -> dict:
    if not password:
        raise ValueError("AES password/key is required.")
    try:
        blob = base64.b64decode(combined)
    except binascii.Error:
        raise ValueError("Invalid base64 data - paste the exact output from the encrypt step.")
    if len(blob) < 16 + 12 + 16:
        raise ValueError("Data too short - not a valid encrypted blob.")
    salt, rest = blob[:16], blob[16:]
    nonce, rest = rest[:12], rest[12:]
    tag, ct = rest[:16], rest[16:]
    derived = _derive_key(password, salt)
    decryptor = Cipher(algorithms.AES(derived), modes.GCM(nonce, tag),
                       backend=default_backend()).decryptor()
    pt = decryptor.update(ct) + decryptor.finalize()
    return {"plaintext": pt.decode("utf-8")}


def _derive_key(password: str, salt: bytes) -> bytes:
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt,
                     iterations=200000, backend=default_backend())
    return kdf.derive(password.encode("utf-8"))


# ---------------------------------------------------------------------------
# Encodings
# ---------------------------------------------------------------------------

def base64_encode(text: str) -> dict:
    return {"result": base64.b64encode(text.encode("utf-8")).decode("ascii")}


def base64_decode(text: str) -> dict:
    try:
        raw = base64.b64decode(text.encode("ascii"), validate=False)
        return {"result": raw.decode("utf-8", errors="replace")}
    except binascii.Error:
        return {"error": "Invalid base64 input."}


def hex_encode(text: str) -> dict:
    return {"result": text.encode("utf-8").hex()}


def hex_decode(text: str) -> dict:
    try:
        raw = bytes.fromhex(text.replace(" ", ""))
        return {"result": raw.decode("utf-8", errors="replace")}
    except ValueError:
        return {"error": "Invalid hex input."}


def binary_encode(text: str) -> dict:
    return {"result": " ".join(f"{b:08b}" for b in text.encode("utf-8"))}


def binary_decode(text: str) -> dict:
    try:
        bits = text.replace(" ", "").replace("\n", "")
        if len(bits) % 8 != 0:
            raise ValueError
        raw = bytes(int(bits[i:i+8], 2) for i in range(0, len(bits), 8))
        return {"result": raw.decode("utf-8", errors="replace")}
    except (ValueError, TypeError):
        return {"error": "Invalid binary input - must be 8-bit groups of 0 and 1."}


def url_encode(text: str) -> dict:
    return {"result": urllib.parse.quote(text, safe="")}


def url_decode(text: str) -> dict:
    return {"result": urllib.parse.unquote(text)}


# ---------------------------------------------------------------------------
# Morse Code
# ---------------------------------------------------------------------------

MORSE = {
    "A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".", "F": "..-.",
    "G": "--.", "H": "....", "I": "..", "J": ".---", "K": "-.-", "L": ".-..",
    "M": "--", "N": "-.", "O": "---", "P": ".--.", "Q": "--.-", "R": ".-.",
    "S": "...", "T": "-", "U": "..-", "V": "...-", "W": ".--", "X": "-..-",
    "Y": "-.--", "Z": "--..",
    "0": "-----", "1": ".----", "2": "..---", "3": "...--", "4": "....-",
    "5": ".....", "6": "-....", "7": "--...", "8": "---..", "9": "----.",
    ".": ".-.-.-", ",": "--..--", "?": "..--..", "'": ".----.", "!": "-.-.--",
    "/": "-..-.", "(": "-.--.", ")": "-.--.-", "&": ".-...", ":": "---...",
    ";": "-.-.-.", "=": "-...-", "+": ".-.-.", "-": "-....-", "_": "..--.-",
    '"': ".-..-.", "$": "...-..-", "@": ".--.-.",
}

MORSE_REVERSE = {v: k for k, v in MORSE.items()}


def morse_encode(text: str) -> dict:
    out = []
    for ch in text.upper():
        if ch == " ":
            out.append("/")
        elif ch in MORSE:
            out.append(MORSE[ch])
        else:
            out.append("#")
    return {"result": " ".join(out)}


def morse_decode(code: str) -> dict:
    out = []
    for token in code.strip().split():
        if token == "/":
            out.append(" ")
        elif token in MORSE_REVERSE:
            out.append(MORSE_REVERSE[token])
        else:
            return {"error": f"Unknown morse token: '{token}'"}
    return {"result": "".join(out)}
