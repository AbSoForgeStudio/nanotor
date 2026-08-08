"""
Web reconnaissance tools: HTTP header analysis, SSL certificate checks,
meta/robots analysis, and content extraction (URLs, emails).
Only passive requests are made - safe for authorized testing.
"""

import re
import socket
import ssl
import datetime

import requests


def _get(url: str, timeout: int = 10) -> requests.Response:
    return requests.get(
        url,
        timeout=timeout,
        allow_redirects=True,
        verify=True,
        headers={
            "User-Agent": "NanoTor-Lab/1.0 (Security Education Tool)",
            "Accept": "text/html,application/xhtml+xml,*/*",
            "Connection": "close",
        },
    )


# ---------------------------------------------------------------------------
# HTTP Header Analyzer
# ---------------------------------------------------------------------------

def http_headers(url: str) -> dict:
    url = _normalize(url)
    if not url:
        return {"error": "A valid URL is required. Example: https://example.com"}

    try:
        resp = _get(url)
    except requests.exceptions.SSLError as e:
        return {"error": f"SSL/TLS error: {e}. Try http:// or fix the certificate."}
    except requests.exceptions.ConnectionError as e:
        return {"error": f"Connection failed: {e}"}
    except Exception as e:
        return {"error": f"Request failed: {e}"}

    headers = {k: v for k, v in resp.headers.items()}
    server = headers.get("Server", "n/a")
    powered = headers.get("X-Powered-By", "n/a")
    redirects = [(r.status_code, r.url) for r in resp.history]

    # security header assessment
    security_checks = []
    def add(name, present, note):
        security_checks.append({"header": name, "present": present, "note": note})

    add("Content-Security-Policy", "Content-Security-Policy" in headers,
        "Protects against XSS/data injection. Missing CSP is a red flag.")
    add("X-Frame-Options", "X-Frame-Options" in headers,
        "Prevents clickjacking (frame embedding).")
    add("Strict-Transport-Security", "Strict-Transport-Security" in headers,
        "Forces HTTPS. Should be present on all HTTPS sites.")
    add("X-Content-Type-Options", "X-Content-Type-Options" in headers,
        "Stops MIME-sniffing attacks.")
    add("Referrer-Policy", "Referrer-Policy" in headers,
        "Controls information leaked in the Referer header.")
    add("Permissions-Policy", "Permissions-Policy" in headers,
        "Restricts browser features (camera, mic, etc).")

    cookie_flags = []
    if resp.cookies:
        for c in resp.cookies:
            cookie_flags.append({
                "name": c.name,
                "secure": bool(c.secure),
                "httponly": bool(c.has_nonstandard_attr("HttpOnly")) or (c._rest.get("HttpOnly") is True),
                "samesite": c.get_nonstandard_attr("SameSite") or "unspecified",
            })
    else:
        cookie_flags = "No cookies set."

    info_leak = []
    for h, pat in [("Server", r"nginx|apache|IIS|cloudflare"), ("X-Powered-By", r"PHP|ASP|Express|Python")]:
        v = headers.get(h, "")
        if re.search(pat, v, re.I):
            info_leak.append(f"{h}: {v}")

    return {
        "url": url,
        "status": resp.status_code,
        "final_url": resp.url,
        "elapsed": round(resp.elapsed.total_seconds(), 2),
        "server": server,
        "powered_by": powered,
        "headers": headers,
        "redirects": redirects,
        "security_checks": security_checks,
        "cookie_flags": cookie_flags,
        "info_leak": info_leak,
    }


# ---------------------------------------------------------------------------
# SSL / TLS Certificate Checker
# ---------------------------------------------------------------------------

def ssl_check(host: str, port: int = 443) -> dict:
    host = host.strip().replace("https://", "").replace("http://", "").rstrip("/")
    if not host:
        return {"error": "Host is required. Example: example.com"}
    port = int(port or 443)
    if port not in (443, 8443):
        return {"error": "Port must be 443 or 8443."}

    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=12) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                cipher = tls.cipher()
                version = tls.version()
    except ssl.SSLError as e:
        return {"error": f"SSL handshake failed: {e}"}
    except socket.gaierror:
        return {"error": f"Could not resolve host: {host}"}
    except OSError as e:
        return {"error": f"Connection failed: {e}"}

    if not cert:
        return {"host": host, "port": port, "error": "No certificate presented."}

    not_before = datetime.datetime.strptime(cert.get("notBefore"), "%b %d %H:%M:%S %Y %Z")
    not_after = datetime.datetime.strptime(cert.get("notAfter"), "%b %d %H:%M:%S %Y %Z")
    days_left = (not_after - datetime.datetime.utcnow()).days

    return {
        "host": host,
        "port": port,
        "subject": cert.get("subject"),
        "issuer": cert.get("issuer"),
        "not_before": not_before.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "not_after": not_after.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "days_left": days_left,
        "expired": not_after < datetime.datetime.utcnow(),
        "near_expiry": 0 <= days_left <= 30,
        "tls_version": version,
        "cipher": cipher[0] if cipher else "n/a",
        "san": cert.get("subjectAltName"),
    }


# ---------------------------------------------------------------------------
# Meta & Robots Analyzer
# ---------------------------------------------------------------------------

def meta_analyzer(url: str) -> dict:
    url = _normalize(url)
    if not url:
        return {"error": "A valid URL is required. Example: https://example.com"}
    try:
        resp = _get(url)
    except Exception as e:
        return {"error": f"Request failed: {e}"}

    text = resp.text
    title = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
    metas = re.findall(r'<meta\s+([^>]*?)/?>', text, re.I)

    parsed_metas = {}
    for m in metas:
        name = re.search(r'(?:name|property)\s*=\s*["\']([^"\']+)', m, re.I)
        content = re.search(r'content\s*=\s*["\']([^"\']*)', m, re.I)
        if name and content:
            parsed_metas.setdefault(name.group(1).lower(), content.group(1))

    robots = _fetch_robots(resp.url)

    return {
        "url": resp.url,
        "status": resp.status_code,
        "title": title.group(1).strip() if title else "n/a",
        "meta": parsed_metas,
        "robots": robots,
    }


def _fetch_robots(url: str) -> dict:
    from urllib.parse import urlparse
    parts = urlparse(url)
    robots_url = f"{parts.scheme}://{parts.netloc}/robots.txt"
    try:
        r = requests.get(robots_url, timeout=8,
                         headers={"User-Agent": "NanoTor-Lab/1.0"})
        if r.status_code == 200 and "text/plain" in r.headers.get("Content-Type", ""):
            lines = r.text.splitlines()
            disallowed = [l for l in lines if l.lower().startswith("disallow:")]
            return {"exists": True, "url": robots_url,
                    "disallowed_paths": disallowed or ["(none)"],
                    "raw": r.text[:2000]}
        return {"exists": False, "url": robots_url}
    except Exception:
        return {"exists": False, "url": robots_url, "error": "Could not fetch."}


# ---------------------------------------------------------------------------
# Content extractors
# ---------------------------------------------------------------------------

def extract_urls(url: str) -> dict:
    url = _normalize(url)
    if not url:
        return {"error": "A valid URL is required."}
    try:
        resp = _get(url)
    except Exception as e:
        return {"error": f"Request failed: {e}"}

    from urllib.parse import urljoin, urlparse
    page = resp.text
    found = set()
    for m in re.findall(r'href\s*=\s*["\']([^"\']+)["\']', page, re.I):
        absolute = urljoin(resp.url, m)
        if absolute.startswith(("http://", "https://")):
            found.add(absolute)
    for m in re.findall(r'src\s*=\s*["\']([^"\']+)["\']', page, re.I):
        absolute = urljoin(resp.url, m)
        if absolute.startswith(("http://", "https://")):
            found.add(absolute)

    found = sorted(found)
    internal = [u for u in found if urlparse(u).netloc == urlparse(resp.url).netloc]
    external = [u for u in found if urlparse(u).netloc != urlparse(resp.url).netloc]
    return {"url": resp.url, "total": len(found),
            "internal": internal, "external": external}


def extract_emails(url: str) -> dict:
    url = _normalize(url)
    if not url:
        return {"error": "A valid URL is required."}
    try:
        resp = _get(url)
    except Exception as e:
        return {"error": f"Request failed: {e}"}

    emails = sorted(set(
        m.lower() for m in re.findall(
            r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", resp.text)
        if not m.lower().endswith((".png", ".jpg", ".gif", ".svg"))
    ))
    return {"url": resp.url, "total": len(emails), "emails": emails}


def _normalize(url: str) -> str:
    url = (url or "").strip()
    if not url:
        return ""
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url
