"""
OSINT tools: image metadata (EXIF) extraction and a local reference dump.
These gather publicly available information - always respect privacy laws.
"""

import io
import json
import os


# ---------------------------------------------------------------------------
# EXIF / Image Metadata extraction (e.g. from selfies / phone photos)
# ---------------------------------------------------------------------------

def extract_metadata(file_bytes: bytes, filename: str) -> dict:
    try:
        from PIL import Image, ExifTags
    except ImportError:
        return {"error": "Pillow is not installed. Run: pip install Pillow"}

    try:
        img = Image.open(io.BytesIO(file_bytes))
    except Exception as e:
        return {"error": f"Could not open image: {e}"}

    info = {
        "filename": filename,
        "format": img.format,
        "size": (img.width, img.height),
        "mode": img.mode,
        "is_animated": getattr(img, "is_animated", False),
        "frames": getattr(img, "n_frames", 1),
    }

    # Basic info
    for k in ("progressive", "dpi"):
        try:
            if k in img.info:
                info[k] = str(img.info[k])
        except Exception:
            pass

    try:
        exif_raw = img._getexif()
    except Exception:
        exif_raw = None

    if not exif_raw:
        info["exif"] = None
        info["privacy_note"] = "No EXIF data found. This image contains no embedded metadata."
        return info

    exif = {}
    for tag_id, value in exif_raw.items():
        name = ExifTags.TAGS.get(tag_id, str(tag_id))
        exif[name] = str(value)

    # GPS extraction (the juicy privacy leak)
    gps = {}
    if "GPSInfo" in exif:
        try:
            gps_raw = exif_raw.get(34853)  # GPSInfo tag
            def to_degrees(vals, ref):
                d = float(vals[0]); m = float(vals[1]); s = float(vals[2])
                deg = d + m / 60.0 + s / 3600.0
                if ref in ("S", "W"):
                    deg = -deg
                return round(deg, 6)
            lat = to_degrees(gps_raw[2], gps_raw[1])
            lon = to_degrees(gps_raw[4], gps_raw[3])
            gps = {"latitude": lat, "longitude": lon,
                   "note": "Image contains GPS coordinates - exact location leaked!"}
        except Exception:
            gps = {"note": "GPS tag present but could not be parsed."}

    privacy = ["Make", "Model", "Software", "DateTimeOriginal", "GPSInfo"]
    leaked = [p for p in privacy if p in exif]
    info["exif"] = exif
    info["gps"] = gps or None
    info["privacy_leaks"] = leaked
    info["privacy_note"] = (
        f"PRIVACY WARNING: This image leaks {len(leaked)} metadata field(s): "
        + ", ".join(leaked) + ". Remove metadata before sharing!"
        if leaked else "No major privacy leaks detected."
    )
    return info


# ---------------------------------------------------------------------------
# Client IP reveal
# ---------------------------------------------------------------------------

def my_ip() -> dict:
    import requests
    try:
        resp = requests.get("https://api.ipify.org?format=json", timeout=10)
        public_ip = resp.json().get("ip", "unknown")
    except Exception:
        public_ip = "Could not determine (offline?)"
    return {"public_ip": public_ip}
