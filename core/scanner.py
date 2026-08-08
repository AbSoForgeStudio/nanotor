"""
Passive web vulnerability scanner.
Checks security headers, cookie flags, exposed paths and common misconfigurations.
Only performs GET requests - non-intrusive, safe for authorized testing.
"""

import re
import requests

from .web import _get, _normalize


COMMON_PATHS = {
    "/robots.txt": ("info", "Robots file - may reveal hidden directories."),
    "/sitemap.xml": ("info", "Sitemap - reveals site structure."),
    "/.git/HEAD": ("high", "Exposed Git repository! Source code may be downloadable."),
    "/.git/config": ("high", "Exposed Git config - potential credential leak."),
    "/.env": ("high", "Environment file exposed - potential secrets leak."),
    "/admin": ("medium", "Admin panel exposed without protection."),
    "/login": ("info", "Login page present."),
    "/wp-admin": ("high", "WordPress admin panel - common brute-force target."),
    "/.htaccess": ("medium", "Apache config file may be exposed."),
    "/config.php": ("medium", "Config file exposure - potential credential leak."),
    "/backup.zip": ("medium", "Backup archive exposed - may contain sensitive data."),
    "/phpinfo.php": ("medium", "PHP info page - reveals server internals."),
    "/server-status": ("medium", "Apache server-status may be exposed."),
    "/.DS_Store": ("low", "Mac metadata file exposed."),
    "/api": ("info", "API endpoint detected."),
    "/swagger": ("info", "Swagger/API docs may be exposed."),
    "/vendor": ("info", "Composer vendor directory."),
    "/node_modules": ("medium", "node_modules may be publicly accessible."),
    "/.svn/entries": ("medium", "SVN metadata exposed."),
}


def web_vuln_scan(url: str) -> dict:
    url = _normalize(url)
    if not url:
        return {"error": "A valid URL is required. Example: https://example.com"}

    try:
        resp = _get(url)
    except requests.exceptions.SSLError:
        return {"error": "SSL/TLS error - try http:// or fix the certificate."}
    except requests.exceptions.ConnectionError as e:
        return {"error": f"Connection failed: {e}"}
    except Exception as e:
        return {"error": f"Request failed: {e}"}

    findings = []
    headers = resp.headers

    def add(sev, title, detail):
        findings.append({"severity": sev, "title": title, "detail": detail})

    # --- Security header checks ---
    checks = [
        ("Content-Security-Policy", "high",
         "Missing Content-Security-Policy header - site is exposed to XSS and injection attacks."),
        ("X-Frame-Options", "medium",
         "Missing X-Frame-Options - site may be vulnerable to clickjacking."),
        ("Strict-Transport-Security", "medium",
         "Missing HSTS header - downgrade attacks possible."),
        ("X-Content-Type-Options", "low",
         "Missing X-Content-Type-Options - MIME-sniffing attacks possible."),
        ("Referrer-Policy", "low",
         "Missing Referrer-Policy - referrer information may leak."),
        ("Permissions-Policy", "low",
         "Missing Permissions-Policy - browser features unrestricted."),
    ]
    for h, sev, note in checks:
        if h not in headers:
            add(sev, f"Missing security header: {h}", note)

    # --- Cookie flags ---
    set_cookie = headers.get_all("Set-Cookie") if hasattr(headers, "get_all") else []
    if not set_cookie and "Set-Cookie" in headers:
        set_cookie = [headers["Set-Cookie"]]

    if set_cookie:
        for cookie in set_cookie:
            cookie_name = cookie.split("=", 1)[0].strip()
            if "Secure" not in cookie:
                add("medium", f"Cookie '{cookie_name}' missing Secure flag",
                    "Cookie can be sent over plain HTTP - session hijack risk.")
            if "HttpOnly" not in cookie:
                add("medium", f"Cookie '{cookie_name}' missing HttpOnly flag",
                    "Cookie is readable by JavaScript - XSS can steal it.")
            if "SameSite" not in cookie:
                add("low", f"Cookie '{cookie_name}' missing SameSite attribute",
                    "CSRF protection may be weaker.")

    # --- Technology / info leak ---
    server = headers.get("Server", "")
    if server:
        add("low", f"Server header disclosed: {server}", "Reveals web server software version.")
    powered = headers.get("X-Powered-By", "")
    if powered:
        add("low", f"X-Powered-By disclosed: {powered}", "Reveals framework/technology stack.")

    # --- Path probing (parallel, short timeout) ---
    probed = []
    import concurrent.futures

    def probe(path, sev, note):
        try:
            r = requests.get(url + path, timeout=5, allow_redirects=False,
                             headers={"User-Agent": "NanoTor-Lab/1.0"})
            return {"path": path, "status": r.status_code, "severity": sev, "note": note}
        except Exception:
            return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        futures = {ex.submit(probe, path, sev, note): path
                   for path, (sev, note) in COMMON_PATHS.items()}
        for fut in concurrent.futures.as_completed(futures):
            res = fut.result()
            if res and res["status"] < 400:
                probed.append(res)
                add(res["severity"], f"Path accessible: {res['path']} (HTTP {res['status']})", res["note"])
    probed.sort(key=lambda x: x["path"])

    # --- Clickjacking summary ---
    clickjack_risk = "X-Frame-Options" not in headers and "frame-ancestors" not in headers.get("Content-Security-Policy", "")
    if clickjack_risk:
        add("medium", "Clickjacking risk", "Site may be embedded in a malicious iframe.")

    # --- Homepage content hints ---
    body_lower = resp.text.lower()
    if "wp-content" in body_lower:
        add("info", "WordPress detected", "Targeted Wordpress attacks may apply.")
    if "phpmyadmin" in body_lower:
        add("info", "phpMyAdmin login reference found", "Database admin interface likely present.")
    if re.search(r"<form[^>]*password", resp.text, re.I):
        add("info", "Login form detected on homepage", "Potential target for credential attacks.")

    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: severity_order.get(f["severity"], 9))
    high_count = sum(1 for f in findings if f["severity"] in ("high", "critical"))
    medium_count = sum(1 for f in findings if f["severity"] == "medium")
    low_count = sum(1 for f in findings if f["severity"] == "low")

    if high_count:
        overall = "High Risk"
    elif medium_count:
        overall = "Medium Risk"
    elif low_count:
        overall = "Low Risk"
    else:
        overall = "Good"

    return {
        "url": url,
        "status": resp.status_code,
        "overall": overall,
        "counts": {"high": high_count, "medium": medium_count, "low": low_count},
        "findings": findings,
        "probed_paths": probed,
        "note": "Passive scan only (GET requests). Active exploitation testing requires written authorization.",
    }
