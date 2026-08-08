"""
Tool registry: metadata for every tool plus the handler that connects the
web API to the core engine. Handlers return either {"error": "..."} or
{"rows": [...], "title": "..."} using the structured render helpers.
"""

import io

from . import password as pw
from . import hashing as hf
from . import crypto as cr
from . import network as nt
from . import web as wb
from . import scanner as sc
from . import osint as os
from . import crack as ck
from . import render as r


# ---------------------------------------------------------------------------
# Handlers
# ---------------------------------------------------------------------------

def h_password_generator(p):
    pwds = pw.generate_password(
        length=r.as_int(p.get("length"), 16),
        upper=r.as_bool(p.get("upper"), True),
        lower=r.as_bool(p.get("lower"), True),
        digits=r.as_bool(p.get("digits"), True),
        symbols=r.as_bool(p.get("symbols"), True),
        exclude=(p.get("exclude") or ""),
        count=r.as_int(p.get("count"), 1),
    )
    return {"title": "Generated Passwords", "rows": [r.head("⚡ " + w) for w in pwds] + [r.msg("Copy one and store it in a password manager.", "info")]}


def h_password_checker(p):
    pwd = p.get("password") or ""
    if not pwd:
        return {"error": "Enter a password to analyze."}
    res = pw.analyze_strength(pwd)
    style = {"Very Strong": "ok", "Strong": "ok", "Fair": "warn",
             "Weak": "err", "Very Weak": "err"}[res["level"]]
    rows = [
        r.kv("Score", f"{res['score']} / 100"),
        r.kv("Strength Level", res["level"]),
        r.kv("Entropy", f"{res['entropy']} bits"),
        r.kv("Length", res["length"]),
        r.msg(res["verdict"], style),
        r.head("Character checks"),
    ]
    for c in res["checks"]:
        rows.append(r.kv(("✅ " if c["passed"] else "❌ ") + c["label"], c["note"] or "passed"))
    if res["suggestions"]:
        rows.append(r.head("Suggestions"))
        for s in res["suggestions"]:
            rows.append(r.msg("→ " + s, "warn"))
    return {"title": "Password Strength Analysis", "rows": rows}


def h_breach_check(p):
    pwd = p.get("password") or ""
    if not pwd:
        return {"error": "Enter a password to check."}
    res = pw.check_breach(pwd)
    if not res.get("ok"):
        return {"error": res.get("error", "Breach check failed.")}
    return {"title": "Breach Check Result", "rows": [
        r.kv("SHA-1 prefix sent", ""),
        r.msg("🔒 Full password/hash never leaves your browser's network. Only a 5-char prefix is sent to the HIBP API (k-anonymity).", "info"),
        r.kv("Password appeared in breaches", f"{res['count']:,} time(s)"),
        r.msg(res["message"], "err" if res["breached"] else "ok"),
    ]}


def h_hash_generator(p):
    text = p.get("text") or ""
    if not text:
        return {"error": "Enter text to hash."}
    algo = p.get("algo") or "sha256"
    secret = p.get("secret") or ""
    res = hf.hash_text(text, algo, secret)
    if "error" in res:
        return {"error": res["error"]}
    rows = [r.kv("Algorithm", res.get("type", algo))]
    if "result" in res:
        rows.append(r.raw(res["result"]))
    if res.get("valid") is not None:
        rows.append(r.msg("MATCH!" if res["valid"] else "No match.", "ok" if res["valid"] else "err"))
    rows.append(r.msg("Hashing is one-way. You cannot recover the original text from this output.", "info"))
    return {"title": "Hash Output", "rows": rows}


def h_hash_identify(p):
    h = p.get("hash") or ""
    res = hf.identify_hash(h)
    if "error" in res:
        return {"error": res["error"]}
    return {"title": "Hash Identification", "rows": [
        r.kv("Identified as", res["identified"]),
        r.kv("Confidence", res["confidence"]),
        r.msg(res["notes"], "warn"),
    ]}


def h_hash_cracker(p):
    target = p.get("hash") or ""
    algo = p.get("algorithm") or "md5"
    if not target:
        return {"error": "Enter the hash to crack."}
    extra = p.get("extra_words") or ""
    res = ck.crack_hash(target, algo, extra.splitlines() if extra else None)
    if "error" in res:
        return {"error": res["error"]}
    if res["cracked"]:
        return {"title": "CRACKED! 🔓", "rows": [
            r.kv("Algorithm", algo),
            r.kv("Cracked password", res["password"]),
            r.kv("Attempts", f"{res['attempts']:,}"),
            r.msg(res["note"], "warn"),
        ]}
    return {"title": "Not Cracked", "rows": [
        r.kv("Attempts", f"{res['attempts']:,}"),
        r.msg(res["note"], "warn"),
        r.msg("This demonstrates why salted, slow hashes (bcrypt/argon2) protect passwords.", "info"),
    ]}


def _cipher_handler(p, fn, label):
    text = p.get("text") or ""
    if not text:
        return {"error": f"Enter text to {label}."}
    try:
        out = fn(text, p.get("shift") or 0)
    except (ValueError, TypeError) as e:
        return {"error": str(e)}
    return {"title": label, "rows": [r.head(out)]}


def h_caesar(p):
    return _cipher_handler(p, lambda t, s: cr.caesar(t, s, p.get("direction") == "decrypt"), "Caesar Cipher Output")


def h_vigenere(p):
    def fn(t, _):
        return cr.vigenere(t, p.get("key") or "", p.get("direction") == "decrypt")
    return _cipher_handler(p, fn, "Vigenère Output")


def h_aes_encrypt(p):
    text = p.get("plaintext") or ""
    password = p.get("password") or ""
    if not text or not password:
        return {"error": "Both plaintext and password are required."}
    res = cr.aes_encrypt(text, password)
    return {"title": "AES-256-GCM Encryption", "rows": [
        r.kv("Algorithm", "AES-256-GCM (key via PBKDF2-SHA256, 200k iterations)"),
        r.head("Combined blob (paste this into the Decrypt tool)"),
        r.raw(res["combined"]),
        r.head("Components"),
        r.kv("Ciphertext (base64)", res["ciphertext"]),
        r.kv("Salt (base64)", res["salt"]),
        r.kv("Nonce (base64)", res["nonce"]),
        r.kv("Auth tag (base64)", res["tag"]),
        r.msg("The salt and nonce are random per message - same text encrypts differently every time.", "info"),
    ]}


def h_aes_decrypt(p):
    combined = p.get("combined") or ""
    password = p.get("password") or ""
    if not combined or not password:
        return {"error": "Both the combined blob and password are required."}
    try:
        res = cr.aes_decrypt(combined, password)
    except ValueError as e:
        return {"error": str(e)}
    return {"title": "Decrypted", "rows": [r.head(res["plaintext"])]}


def _encode_decode_handler(p, enc_fn, dec_fn, label):
    text = p.get("text") or ""
    if not text:
        return {"error": f"Enter text to {label}."}
    res = dec_fn(text) if p.get("direction") == "decode" else enc_fn(text)
    if "error" in res:
        return {"error": res["error"]}
    return {"title": label, "rows": [r.head(res["result"])]}


def h_base64(p):
    return _encode_decode_handler(p, cr.base64_encode, cr.base64_decode, "Base64 Result")


def h_hex(p):
    return _encode_decode_handler(p, cr.hex_encode, cr.hex_decode, "Hex Result")


def h_binary(p):
    return _encode_decode_handler(p, cr.binary_encode, cr.binary_decode, "Binary Result")


def h_url(p):
    return _encode_decode_handler(p, cr.url_encode, cr.url_decode, "URL Encode/Decode Result")


def h_morse(p):
    text = p.get("text") or ""
    if not text:
        return {"error": "Enter text or morse code."}
    res = cr.morse_decode(text) if p.get("direction") == "decode" else cr.morse_encode(text)
    if "error" in res:
        return {"error": res["error"]}
    return {"title": "Morse Result", "rows": [r.head(res["result"])]}


def h_port_scan(p):
    host = p.get("host") or ""
    res = nt.port_scan(host, p.get("ports") or "1-1000")
    if "error" in res:
        return {"error": res["error"]}
    rows = [r.kv("Host", res["host"]),
            r.kv("Ports scanned", f"{res['total_scanned']:,}"),
            r.kv("Open ports", f"{res['open_count']}"),
            r.kv("Scan time", f"{res['elapsed']}s")]
    if res["open_ports"]:
        rows.append(r.table(["Port", "Service"], [[prt, res["services"].get(prt, "Unknown")] for prt in res["open_ports"]]))
    else:
        rows.append(r.msg("No open ports found in the given range.", "info"))
    rows.append(r.msg("⚠️ Only scan systems you own or have written authorization to test.", "warn"))
    return {"title": "Port Scan Results", "rows": rows}


def h_ping(p):
    host = p.get("host") or ""
    res = nt.ping(host, p.get("count") or 4)
    if "error" in res:
        return {"error": res["error"]}
    rows = [r.kv("Host", res["host"]),
            r.kv("Reachable", res["reachable"]),
            r.kv("Packet loss", f"{res['packet_loss']}%")]
    if res.get("rtt"):
        rows.append(r.kv("Latency (ms)", f"min {res['rtt']['min']} / avg {res['rtt']['avg']} / max {res['rtt']['max']}"))
    rows.append(r.head("Raw output"))
    rows.append(r.raw(res["raw"]))
    return {"title": "Ping Results", "rows": rows}


def h_traceroute(p):
    host = p.get("host") or ""
    res = nt.traceroute(host, p.get("max_hops") or 20)
    if "error" in res:
        return {"error": res["error"]}
    return {"title": "Traceroute Results", "rows": [
        r.kv("Target", res["host"]),
        r.kv("Hops shown", res["hops"]),
        r.head("Route"),
        r.raw(res["raw"]),
    ]}


def h_dns(p):
    host = p.get("domain") or ""
    res = nt.dns_lookup(host)
    if "error" in res:
        return {"error": res["error"]}
    rows = [r.kv("Domain", res["host"])]
    for rec_type, values in res["records"].items():
        rows.append(r.head(f"{rec_type} records"))
        rows.append(r.raw("\n".join(values) if isinstance(values, list) else values))
    return {"title": "DNS Lookup Results", "rows": rows}


def h_subdomains(p):
    domain = p.get("domain") or ""
    res = nt.subdomain_finder(domain)
    if "error" in res:
        return {"error": res["error"]}
    rows = [r.kv("Domain", res["domain"]),
            r.kv("Subdomains tested", res["tested"]),
            r.kv("Subdomains found", res["found_count"]),
            r.kv("Time", f"{res['elapsed']}s")]
    if res["found"]:
        rows.append(r.table(["Subdomain", "IP address(es)"],
                            [[f["subdomain"], ", ".join(f["ips"])] for f in res["found"]]))
    else:
        rows.append(r.msg("No subdomains found with the built-in wordlist.", "info"))
    rows.append(r.msg("⚠️ Enumerate only domains you own or are authorized to test.", "warn"))
    return {"title": "Subdomain Enumeration", "rows": rows}


def h_ip_lookup(p):
    query = p.get("query") or ""
    res = nt.ip_lookup(query)
    if "error" in res:
        return {"error": res["error"]}
    return {"title": "IP Geolocation", "rows": [
        r.kv("Query", res["query"]),
        r.kv("IP address", res["ip"]),
        r.kv("Country", f"{res['country']} ({res['country_code']})"),
        r.kv("Region", res["region"]),
        r.kv("City", res["city"]),
        r.kv("Coordinates", f"{res['lat']}, {res['lon']}"),
        r.kv("Timezone", res["timezone"]),
        r.kv("ISP", res["isp"]),
        r.kv("Organization", res["org"]),
        r.kv("ASN", res["as"]),
    ]}


def h_live_trace(p):
    query = p.get("query") or ""
    if not query:
        return {"error": "Enter an IP address or domain to trace."}
    res = nt.ip_lookup(query)
    if "error" in res:
        return {"error": res["error"]}

    label = f"{res['city']}, {res['country']}" if res.get("city") else res["ip"]
    rows = [
        r.kv("Trace target", res["query"]),
        r.kv("Resolved IP", res["ip"]),
        r.kv("Status", "Location acquired"),
        r.head("Geolocation"),
        r.kv("Country", f"{res['country']} ({res['country_code']})"),
        r.kv("Region", res["region"]),
        r.kv("City", res["city"]),
        r.kv("Postal code", res["zip"]),
        r.kv("Coordinates", f"{res['lat']}, {res['lon']}"),
        r.kv("Timezone", res["timezone"]),
        r.head("Network / ISP"),
        r.kv("ISP", res["isp"]),
        r.kv("Organization", res["org"]),
        r.kv("ASN", res["as"]),
    ]
    if res.get("lat"):
        rows.append(r.map_row(res["lat"], res["lon"], label, zoom=8))
    rows.append(r.msg("📍 Live trace complete. Marker shows the registered location of this IP.", "info"))
    return {"title": "Live Location Trace", "rows": rows}


def h_whois(p):
    query = p.get("query") or ""
    res = nt.whois_lookup(query)
    if "error" in res:
        return {"error": res["error"]}
    rows = [r.kv("Query", res["query"])]
    if "registered" in res:
        rows.append(r.kv("Registration found", res["registered"]))
    if res.get("server"):
        rows.append(r.kv("WHOIS server", res["server"]))
    rows.append(r.head("WHOIS record"))
    rows.append(r.raw(res["raw"]))
    return {"title": "WHOIS Lookup", "rows": rows}


def h_http_headers(p):
    url = p.get("url") or ""
    res = wb.http_headers(url)
    if "error" in res:
        return {"error": res["error"]}
    rows = [r.kv("URL", res["url"]),
            r.kv("Status code", res["status"]),
            r.kv("Final URL", res["final_url"]),
            r.kv("Response time", f"{res['elapsed']}s"),
            r.kv("Server", res["server"]),
            r.kv("X-Powered-By", res["powered_by"])]
    if res["redirects"]:
        rows.append(r.head("Redirect chain"))
        for code, url in res["redirects"]:
            rows.append(r.kv(f"→ HTTP {code}", url))
    rows.append(r.head("Security header check"))
    for c in res["security_checks"]:
        rows.append(r.kv(("✅ " if c["present"] else "❌ ") + c["header"], c["note"]))
    if res.get("info_leak"):
        rows.append(r.head("Information leakage"))
        for line in res["info_leak"]:
            rows.append(r.msg(line, "warn"))
    rows.append(r.head("Cookies"))
    if isinstance(res["cookie_flags"], list):
        for c in res["cookie_flags"]:
            rows.append(r.kv(c["name"], f"Secure: {c['secure']} | HttpOnly: {c['httponly']} | SameSite: {c['samesite']}"))
    else:
        rows.append(r.msg("No cookies set.", "info"))
    rows.append(r.head("All response headers"))
    rows.append(r.raw("\n".join(f"{k}: {v}" for k, v in res["headers"].items())))
    return {"title": "HTTP Header Analysis", "rows": rows}


def h_ssl(p):
    host = p.get("host") or ""
    res = wb.ssl_check(host, p.get("port") or 443)
    if "error" in res:
        return {"error": res["error"]}
    if res.get("expired"):
        status = r.msg("❌ Certificate is EXPIRED!", "err")
    elif res.get("near_expiry"):
        status = r.msg(f"⚠️ Certificate expires in {res['days_left']} days!", "warn")
    else:
        status = r.msg(f"✅ Certificate valid for {res['days_left']} more days.", "ok")
    rows = [status,
            r.kv("Host", f"{res['host']}:{res['port']}"),
            r.kv("TLS version", res["tls_version"]),
            r.kv("Cipher suite", res["cipher"]),
            r.kv("Issued", res["not_before"]),
            r.kv("Expires", res["not_after"]),
            r.kv("Issuer", _cert_str(res["issuer"])),
            r.kv("Subject", _cert_str(res["subject"])),
            r.kv("Subject Alternative Names", res["san"])]
    return {"title": "SSL / TLS Certificate Check", "rows": rows}


def _cert_str(cert):
    if not cert:
        return "n/a"
    if isinstance(cert, list):
        return ", ".join(f"{k}={v}" for tup in cert for k, v in [tup])
    return str(cert)


def h_meta(p):
    url = p.get("url") or ""
    res = wb.meta_analyzer(url)
    if "error" in res:
        return {"error": res["error"]}
    rows = [r.kv("URL", res["url"]),
            r.kv("Status", res["status"]),
            r.kv("Title", res["title"])]
    if res.get("meta"):
        rows.append(r.head("Meta tags"))
        for k, v in res["meta"].items():
            rows.append(r.kv(k, v[:200]))
    rows.append(r.head("robots.txt"))
    rb = res.get("robots", {})
    if rb.get("exists"):
        rows.append(r.kv("URL", rb["url"]))
        rows.append(r.raw("\n".join(rb.get("disallowed_paths", []))))
    else:
        rows.append(r.msg("No robots.txt found.", "info"))
    return {"title": "Meta & Robots Analyzer", "rows": rows}


def h_url_extract(p):
    url = p.get("url") or ""
    res = wb.extract_urls(url)
    if "error" in res:
        return {"error": res["error"]}
    rows = [r.kv("URL", res["url"]), r.kv("Total links found", res["total"])]
    rows.append(r.head(f"Internal links ({len(res['internal'])})"))
    rows.append(r.raw("\n".join(res["internal"]) if res["internal"] else "(none)"))
    rows.append(r.head(f"External links ({len(res['external'])})"))
    rows.append(r.raw("\n".join(res["external"]) if res["external"] else "(none)"))
    return {"title": "URL Extractor", "rows": rows}


def h_email_extract(p):
    url = p.get("url") or ""
    res = wb.extract_emails(url)
    if "error" in res:
        return {"error": res["error"]}
    rows = [r.kv("URL", res["url"]), r.kv("Emails found", res["total"])]
    rows.append(r.raw("\n".join(res["emails"]) if res["emails"] else "(none found)"))
    rows.append(r.msg("⚠️ Contacting addresses harvested this way without permission is illegal (spam).", "warn"))
    return {"title": "Email Extractor", "rows": rows}


def h_web_scanner(p):
    url = p.get("url") or ""
    res = sc.web_vuln_scan(url)
    if "error" in res:
        return {"error": res["error"]}
    style = {"High Risk": "err", "Medium Risk": "warn", "Low Risk": "warn", "Good": "ok"}.get(res["overall"], "info")
    rows = [r.kv("URL", res["url"]),
            r.kv("Status", res["status"]),
            r.msg(f"Overall risk: {res['overall']}", style),
            r.kv("Findings", f"high: {res['counts']['high']} | medium: {res['counts']['medium']} | low: {res['counts']['low']}")]
    if res["findings"]:
        rows.append(r.head("Findings"))
        for f in res["findings"]:
            icon = {"high": "🔴", "medium": "🟠", "low": "🟡", "info": "🔵", "critical": "🔴"}[f["severity"]]
            rows.append(r.msg(f"{icon} [{f['severity'].upper()}] {f['title']}", "warn" if f["severity"] in ("medium", "high", "critical") else "info"))
            rows.append(r.kv("  Detail", f["detail"]))
    rows.append(r.msg(res["note"], "warn"))
    return {"title": "Web Vulnerability Scan", "rows": rows}


def h_metadata(p, files):
    file = (files or {}).get("file")
    if file is None:
        return {"error": "Upload an image to extract its metadata."}
    try:
        data = file.read()
    except Exception:
        return {"error": "Could not read the uploaded file."}
    if not data:
        return {"error": "Empty file."}
    filename = getattr(file, "filename", None) or getattr(file, "name", None) or "upload.bin"
    res = os.extract_metadata(data, filename)
    if "error" in res:
        return {"error": res["error"]}
    rows = [r.kv("Filename", res["filename"]),
            r.kv("Format", res["format"]),
            r.kv("Dimensions", f"{res['size'][0]} x {res['size'][1]} px"),
            r.kv("Color mode", res["mode"])]
    if res.get("privacy_note"):
        rows.append(r.msg(res["privacy_note"], "warn" if res.get("privacy_leaks") else "info"))
    if res.get("gps"):
        rows.append(r.head("GPS Coordinates"))
        rows.append(r.kv("Latitude", res["gps"].get("latitude")))
        rows.append(r.kv("Longitude", res["gps"].get("longitude")))
        rows.append(r.msg(res["gps"].get("note", ""), "err"))
    if res.get("exif"):
        rows.append(r.head("Full EXIF data"))
        for k, v in list(res["exif"].items())[:30]:
            rows.append(r.kv(k, v[:150]))
    return {"title": "Image Metadata Extraction", "rows": rows}


def h_my_ip(p):
    res = os.my_ip()
    return {"title": "Your Public IP", "rows": [
        r.kv("Public IP", res["public_ip"]),
        r.msg("Use the IP Lookup tool to geolocate it. Fun fact: websites see this when you visit.", "info"),
    ]}


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

def _in(name, label, type, **kw):
    item = {"name": name, "label": label, "type": type}
    item.update(kw)
    return item


def _opt(value, label):
    return {"value": value, "label": label}


TOOLS = [
    {
        "id": "password-generator", "name": "Password Generator", "category": "passwords",
        "icon": "🔑", "desc": "Generate cryptographically-secure random passwords of any length and complexity.",
        "handler": h_password_generator,
        "inputs": [
            _in("length", "Password length", "number", default=16, min=8, max=128),
            _in("count", "How many to generate", "number", default=1, min=1, max=20),
            _in("upper", "Include A-Z", "checkbox", default=True),
            _in("lower", "Include a-z", "checkbox", default=True),
            _in("digits", "Include 0-9", "checkbox", default=True),
            _in("symbols", "Include !@#$ symbols", "checkbox", default=True),
            _in("exclude", "Characters to exclude", "text", placeholder="Optional: 0OIl (avoid confusion)"),
        ],
    },
    {
        "id": "password-checker", "name": "Password Strength Checker", "category": "passwords",
        "icon": "🛡️", "desc": "Score any password 0-100 with entropy math, pattern checks, and smart suggestions.",
        "handler": h_password_checker,
        "inputs": [_in("password", "Password to analyze", "password", placeholder="Type a password...")],
    },
    {
        "id": "breach-check", "name": "Breach Check (HIBP)", "category": "passwords",
        "icon": "🚨", "desc": "Check if a password has appeared in known data breaches - securely, without sending it.",
        "handler": h_breach_check,
        "inputs": [_in("password", "Password to check", "password", placeholder="Never sent to the server fully...")],
    },
    {
        "id": "hash-generator", "name": "Hash Generator", "category": "hashing",
        "icon": "🧮", "desc": "Generate MD5, SHA-1/2/3, BLAKE2, HMAC and bcrypt hashes from any text.",
        "handler": h_hash_generator,
        "inputs": [
            _in("text", "Text to hash", "textarea", placeholder="Type anything..."),
            _in("algo", "Algorithm", "select", default="sha256",
                options=[_opt("md5", "MD5"), _opt("sha1", "SHA-1"), _opt("sha224", "SHA-224"),
                         _opt("sha256", "SHA-256"), _opt("sha384", "SHA-384"), _opt("sha512", "SHA-512"),
                         _opt("sha3_256", "SHA3-256"), _opt("sha3_512", "SHA3-512"),
                         _opt("blake2b", "BLAKE2b"), _opt("bcrypt", "bcrypt (slow, salted)"),
                         _opt("hmac-sha256", "HMAC-SHA256"), _opt("hmac-sha1", "HMAC-SHA1"),
                         _opt("bcrypt-check", "bcrypt verify")]),
            _in("secret", "Secret key (for HMAC) / bcrypt hash (for verify)", "text", placeholder="Optional"),
        ],
    },
    {
        "id": "hash-identifier", "name": "Hash Identifier", "category": "hashing",
        "icon": "🧐", "desc": "Identify the type of an unknown hash from its length and character set.",
        "handler": h_hash_identify,
        "inputs": [_in("hash", "Hash value", "text", placeholder="e.g. 5d41402abc4b2a76b9719d911017c592")],
    },
    {
        "id": "hash-cracker", "name": "Hash Cracker (Dictionary)", "category": "hashing",
        "icon": "💥", "desc": "Educational dictionary attack against weak unsalted hashes using the built-in wordlist.",
        "handler": h_hash_cracker,
        "inputs": [
            _in("hash", "Hash to crack", "text", placeholder="MD5 / SHA-1 / SHA-256 of a common password"),
            _in("algorithm", "Algorithm", "select", default="md5",
                options=[_opt("md5", "MD5"), _opt("sha1", "SHA-1"), _opt("sha224", "SHA-224"),
                         _opt("sha256", "SHA-256"), _opt("sha384", "SHA-384"), _opt("sha512", "SHA-512")]),
            _in("extra_words", "Extra words to try (one per line)", "textarea", placeholder="Optional custom words"),
        ],
    },
    {
        "id": "caesar-cipher", "name": "Caesar Cipher", "category": "crypto",
        "icon": "🔤", "desc": "Shift letters by N positions. The classic cipher from Julius Caesar's era.",
        "handler": h_caesar,
        "inputs": [
            _in("text", "Text", "textarea", placeholder="Your message..."),
            _in("shift", "Shift (0-25)", "number", default=3, min=0, max=25),
            _in("direction", "Direction", "select", default="encrypt",
                options=[_opt("encrypt", "Encrypt"), _opt("decrypt", "Decrypt")]),
        ],
    },
    {
        "id": "vigenere-cipher", "name": "Vigenère Cipher", "category": "crypto",
        "icon": "🗝️", "desc": "Polyalphabetic cipher using a keyword. Stronger than Caesar - try the CTF challenge!",
        "handler": h_vigenere,
        "inputs": [
            _in("text", "Text", "textarea", placeholder="Your message..."),
            _in("key", "Keyword", "text", placeholder="e.g. SHIELD"),
            _in("direction", "Direction", "select", default="encrypt",
                options=[_opt("encrypt", "Encrypt"), _opt("decrypt", "Decrypt")]),
        ],
    },
    {
        "id": "aes-encrypt", "name": "AES-256 Encrypt", "category": "crypto",
        "icon": "🔒", "desc": "Industry-standard AES-256-GCM encryption with a password-derived key.",
        "handler": h_aes_encrypt,
        "inputs": [
            _in("plaintext", "Plaintext", "textarea", placeholder="Secret message..."),
            _in("password", "Password", "password", placeholder="Encryption password (keep it safe!)"),
        ],
    },
    {
        "id": "aes-decrypt", "name": "AES-256 Decrypt", "category": "crypto",
        "icon": "🔓", "desc": "Decrypt an AES-256-GCM blob produced by the encrypt tool.",
        "handler": h_aes_decrypt,
        "inputs": [
            _in("combined", "Combined blob", "textarea", placeholder="Paste the full blob from the Encrypt tool"),
            _in("password", "Password", "password", placeholder="The password used to encrypt"),
        ],
    },
    {
        "id": "base64-tool", "name": "Base64 Encode / Decode", "category": "crypto",
        "icon": "🔡", "desc": "Encode or decode Base64. Remember: encoding is NOT encryption!",
        "handler": h_base64,
        "inputs": [
            _in("text", "Text", "textarea", placeholder="Text or base64 data"),
            _in("direction", "Direction", "select", default="encode",
                options=[_opt("encode", "Encode"), _opt("decode", "Decode")]),
        ],
    },
    {
        "id": "hex-tool", "name": "Hex Encode / Decode", "category": "crypto",
        "icon": "🅱️", "desc": "Convert text to/from hexadecimal representation.",
        "handler": h_hex,
        "inputs": [
            _in("text", "Text", "textarea", placeholder="Text or hex data"),
            _in("direction", "Direction", "select", default="encode",
                options=[_opt("encode", "Encode"), _opt("decode", "Decode")]),
        ],
    },
    {
        "id": "binary-tool", "name": "Binary Encode / Decode", "category": "crypto",
        "icon": "0️⃣", "desc": "Convert text to/from 8-bit binary. Great for the Binary Brains CTF!",
        "handler": h_binary,
        "inputs": [
            _in("text", "Text", "textarea", placeholder="Text or binary (01000110 ...)"),
            _in("direction", "Direction", "select", default="encode",
                options=[_opt("encode", "Encode"), _opt("decode", "Decode")]),
        ],
    },
    {
        "id": "url-tool", "name": "URL Encode / Decode", "category": "crypto",
        "icon": "🔗", "desc": "Percent-encode or decode text for safe use in URLs.",
        "handler": h_url,
        "inputs": [
            _in("text", "Text", "textarea", placeholder="Text or %20encoded%20URL"),
            _in("direction", "Direction", "select", default="encode",
                options=[_opt("encode", "Encode"), _opt("decode", "Decode")]),
        ],
    },
    {
        "id": "morse-tool", "name": "Morse Code", "category": "crypto",
        "icon": "📡", "desc": "Encode and decode Morse code (· −).",
        "handler": h_morse,
        "inputs": [
            _in("text", "Text", "textarea", placeholder="Text or morse (.--. .- - .--. --- .--.)"),
            _in("direction", "Direction", "select", default="encode",
                options=[_opt("encode", "Encode"), _opt("decode", "Decode")]),
        ],
    },
    {
        "id": "port-scanner", "name": "Port Scanner", "category": "network",
        "icon": "🚪", "desc": "Fast multithreaded TCP port scanner. Find open doors on any host.",
        "handler": h_port_scan,
        "inputs": [
            _in("host", "Host", "text", placeholder="example.com or 192.168.1.1"),
            _in("ports", "Ports / range", "text", default="1-1000", placeholder="22 / 80,443 / 1-1000"),
        ],
    },
    {
        "id": "ping-tool", "name": "Ping (ICMP)", "category": "network",
        "icon": "📶", "desc": "Check host reachability and measure latency with ICMP echo.",
        "handler": h_ping,
        "inputs": [
            _in("host", "Host", "text", placeholder="example.com or 8.8.8.8"),
            _in("count", "Ping count", "number", default=4, min=1, max=10),
        ],
    },
    {
        "id": "traceroute-tool", "name": "Traceroute", "category": "network",
        "icon": "🗺️", "desc": "Map the network path packets take to reach a destination.",
        "handler": h_traceroute,
        "inputs": [
            _in("host", "Host", "text", placeholder="example.com"),
            _in("max_hops", "Max hops", "number", default=20, min=3, max=30),
        ],
    },
    {
        "id": "dns-lookup", "name": "DNS Lookup", "category": "network",
        "icon": "📖", "desc": "Resolve A, AAAA, MX, NS, TXT, CNAME and SOA records for any domain.",
        "handler": h_dns,
        "inputs": [_in("domain", "Domain", "text", placeholder="example.com")],
    },
    {
        "id": "subdomain-finder", "name": "Subdomain Finder", "category": "network",
        "icon": "🧭", "desc": "Brute-force subdomains using a 140+ entry wordlist. Expands the attack surface.",
        "handler": h_subdomains,
        "inputs": [_in("domain", "Domain", "text", placeholder="example.com")],
    },
    {
        "id": "ip-lookup", "name": "IP Geolocation", "category": "network",
        "icon": "📍", "desc": "Find the country, city, ISP and coordinates behind any IP or domain.",
        "handler": h_ip_lookup,
        "inputs": [_in("query", "IP or domain", "text", placeholder="8.8.8.8 or example.com")],
    },
    {
        "id": "live-location-trace", "name": "Live Location Trace", "category": "network",
        "icon": "📡", "desc": "Trace any IP or domain to its live location on an interactive dark map - ISP, ASN, coordinates & more.",
        "handler": h_live_trace,
        "inputs": [_in("query", "IP address or domain", "text", placeholder="8.8.8.8 or example.com")],
    },
    {
        "id": "whois-lookup", "name": "WHOIS Lookup", "category": "network",
        "icon": "🗃️", "desc": "Query WHOIS registries to reveal domain registration details.",
        "handler": h_whois,
        "inputs": [_in("query", "Domain or IP", "text", placeholder="example.com")],
    },
    {
        "id": "http-headers", "name": "HTTP Header Analyzer", "category": "web",
        "icon": "🧾", "desc": "Inspect response headers and see if security headers are configured correctly.",
        "handler": h_http_headers,
        "inputs": [_in("url", "URL", "text", placeholder="https://example.com")],
    },
    {
        "id": "ssl-check", "name": "SSL Certificate Checker", "category": "web",
        "icon": "📜", "desc": "Validate an SSL/TLS certificate: expiry, issuer, cipher and SANs.",
        "handler": h_ssl,
        "inputs": [
            _in("host", "Host", "text", placeholder="example.com"),
            _in("port", "Port", "number", default=443, min=1, max=65535),
        ],
    },
    {
        "id": "meta-analyzer", "name": "Meta & Robots Analyzer", "category": "web",
        "icon": "🏷️", "desc": "Extract page title, meta tags, and check robots.txt rules.",
        "handler": h_meta,
        "inputs": [_in("url", "URL", "text", placeholder="https://example.com")],
    },
    {
        "id": "url-extractor", "name": "URL Extractor", "category": "web",
        "icon": "🌐", "desc": "Extract all internal and external links from a web page.",
        "handler": h_url_extract,
        "inputs": [_in("url", "URL", "text", placeholder="https://example.com")],
    },
    {
        "id": "email-extractor", "name": "Email Extractor", "category": "web",
        "icon": "✉️", "desc": "Harvest email addresses found on a web page. For authorized research only.",
        "handler": h_email_extract,
        "inputs": [_in("url", "URL", "text", placeholder="https://example.com")],
    },
    {
        "id": "web-scanner", "name": "Web Vulnerability Scanner", "category": "web",
        "icon": "🕵️", "desc": "Passive scanner: security headers, cookie flags, exposed paths & common misconfigs.",
        "handler": h_web_scanner,
        "inputs": [_in("url", "Target URL", "text", placeholder="https://example.com")],
    },
    {
        "id": "metadata-extractor", "name": "Image Metadata Extractor", "category": "osint",
        "icon": "🖼️", "desc": "Extract EXIF metadata (camera, date, GPS) from images to see what photos leak.",
        "handler": h_metadata, "has_file": True,
        "inputs": [_in("file", "Image file (JPG/PNG)", "file", accept="image/*")],
    },
    {
        "id": "my-ip", "name": "My Public IP", "category": "osint",
        "icon": "💻", "desc": "Reveal your public IP address as seen by the internet.",
        "handler": h_my_ip,
        "inputs": [],
    },
]

CATEGORIES = {
    "passwords": {"name": "Passwords", "icon": "🔑", "desc": "Generate, test and check passwords"},
    "hashing": {"name": "Hash & Crypto", "icon": "🧮", "desc": "Hash, identify, crack and cipher"},
    "crypto": {"name": "Classical Crypto", "icon": "🔐", "desc": "Ciphers, AES and encodings"},
    "network": {"name": "Network", "icon": "🌐", "desc": "Scan, resolve and recon"},
    "web": {"name": "Web Security", "icon": "🕸️", "desc": "Headers, SSL and vulnerabilities"},
    "osint": {"name": "OSINT", "icon": "🔍", "desc": "Open-source intelligence"},
}


def get_tool(tool_id):
    for t in TOOLS:
        if t["id"] == tool_id:
            return t
    return None


def tool_meta(t):
    return {
        "id": t["id"], "name": t["name"], "category": t["category"],
        "icon": t["icon"], "desc": t["desc"], "inputs": t["inputs"],
    }
