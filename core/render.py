"""Helpers for building structured tool output that the frontend renders."""


def title(v):
    return {"t": "title", "v": v}


def head(v):
    return {"t": "head", "v": v}


def kv(k, v):
    return {"t": "kv", "k": str(k), "v": _fmt(v)}


def msg(v, style="info"):
    return {"t": "msg", "v": v, "s": style}


def table(headers, rows):
    return {"t": "table", "headers": headers, "rows": [[_fmt(c) for c in r] for r in rows]}


def raw(v):
    return {"t": "raw", "v": str(v)}


def map_row(lat, lon, label="Target", zoom=8):
    return {"t": "map", "lat": float(lat), "lon": float(lon),
            "label": label, "zoom": int(zoom)}


def _fmt(v):
    if isinstance(v, bool):
        return "✅ Yes" if v else "❌ No"
    if isinstance(v, (list, tuple)):
        if len(v) == 0:
            return "(none)"
        if all(isinstance(x, str) for x in v) and len(v) <= 8:
            return ", ".join(str(x) for x in v)
        return "\n".join(f"• {x}" for x in v)
    if isinstance(v, dict):
        return "\n".join(f"{k}: {_fmt(x)}" for k, x in v.items())
    if v is None:
        return "n/a"
    return str(v)


def as_bool(v, default=False):
    if isinstance(v, bool):
        return v
    if v is None:
        return default
    return str(v).lower() in ("1", "true", "on", "yes", "y")


def as_int(v, default=0):
    try:
        return int(v)
    except (TypeError, ValueError):
        return default
