"""Small shared helpers used across the core modules."""

import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(BASE_DIR, "data")


def data_path(filename: str) -> str:
    return os.path.join(DATA_DIR, filename)


def load_lines(filename: str) -> list:
    """Load a text file from the data dir, skipping blanks/comments."""
    path = data_path(filename)
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8", errors="ignore") as f:
        return [ln.strip() for ln in f if ln.strip() and not ln.startswith("#")]
