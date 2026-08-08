"""
Network tools: port scanner, ping, traceroute, DNS lookup, subdomain finder,
IP geolocation, and WHOIS. All scans are passive/respectful with timeouts.

WARNING: Only scan networks/hosts you own or have explicit permission to test.
"""

import concurrent.futures
import re
import socket
import subprocess
import time

import dns.resolver
import requests

from .helpers import data_path

# ---------------------------------------------------------------------------
# Port Scanner (TCP connect)
# ---------------------------------------------------------------------------

def port_scan(host: str, ports: str = "1-1000", timeout: float = 1.5) -> dict:
    host = host.strip()
    if not host:
        return {"error": "Host is required."}
    try:
        socket.gethostbyname(host)
    except socket.gaierror:
        return {"error": f"Could not resolve host: {host}"}

    port_list = parse_ports(ports)
    if not port_list:
        return {"error": f"No valid ports in range: {ports}"}
    if len(port_list) > 10000:
        return {"error": "Maximum 10,000 ports per scan."}

    open_ports = []
    start = time.time()

    def check(p):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(min(timeout, 3.0))
        result = sock.connect_ex((host, p))
        sock.close()
        return p, result == 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=300) as ex:
        for p, is_open in ex.map(check, port_list):
            if is_open:
                open_ports.append(p)

    open_ports.sort()
    elapsed = round(time.time() - start, 2)
    services = {p: port_service(p) for p in open_ports}

    return {
        "host": host,
        "total_scanned": len(port_list),
        "open_count": len(open_ports),
        "open_ports": open_ports,
        "services": services,
        "elapsed": elapsed,
        "status": "Completed",
    }


def parse_ports(spec: str) -> list:
    """Parse '22', '80,443', '1-100', '22,80,443-445' into a sorted list."""
    result = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            try:
                a, b = part.split("-", 1)
                a, b = int(a), int(b)
                if 1 <= a <= 65535 and 1 <= b <= 65535 and a <= b:
                    result.update(range(a, b + 1))
            except ValueError:
                continue
        else:
            try:
                p = int(part)
                if 1 <= p <= 65535:
                    result.add(p)
            except ValueError:
                continue
    return sorted(result)


def port_service(port: int) -> str:
    common = {
        20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
        53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3",
        111: "RPC", 119: "NNTP", 123: "NTP", 135: "MS-RPC", 139: "NetBIOS",
        143: "IMAP", 161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB",
        465: "SMTPS", 514: "Syslog", 587: "SMTP", 636: "LDAPS",
        873: "Rsync", 993: "IMAPS", 995: "POP3S", 1080: "SOCKS",
        1433: "MSSQL", 1521: "Oracle", 1723: "PPTP", 2049: "NFS",
        2375: "Docker", 2376: "Docker-TLS", 3000: "Dev/Web", 3306: "MySQL",
        3389: "RDP", 4369: "RabbitMQ", 5000: "Dev/Web", 5060: "SIP",
        5432: "PostgreSQL", 5900: "VNC", 5984: "CouchDB", 6379: "Redis",
        6443: "Kubernetes", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
        8888: "HTTP-Alt", 9000: "App", 9200: "Elasticsearch",
        27017: "MongoDB", 50000: "SAP",
    }
    return common.get(port, "Unknown")


# ---------------------------------------------------------------------------
# Ping
# ---------------------------------------------------------------------------

def ping(host: str, count: int = 4) -> dict:
    host = host.strip()
    if not host:
        return {"error": "Host is required."}
    count = max(1, min(int(count or 4), 10))

    import platform
    system = platform.system().lower()
    if system == "windows":
        cmd = ["ping", "-n", str(count), host]
    else:
        cmd = ["ping", "-c", str(count), "-W", "3", host]

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    except FileNotFoundError:
        return {"error": "ping utility not available on this system."}
    except subprocess.TimeoutExpired:
        return {"error": "ping timed out."}

    output = proc.stdout + proc.stderr
    lines = [l for l in output.splitlines() if l.strip()]

    # parse packet loss + rtt (works for linux/mac/windows output variants)
    loss = None
    m = re.search(r"(\d{1,3})% packet loss", output, re.I)
    if not m:
        m = re.search(r"\((\d{1,3})% loss\)", output, re.I)
    if m:
        loss = int(m.group(1))

    rtts = re.findall(r"time[=<](\d+(?:\.\d+)?)\s*ms", output, re.I)
    rtt_stats = {}
    if rtts:
        vals = [float(x) for x in rtts]
        rtt_stats = {
            "min": min(vals), "avg": round(sum(vals) / len(vals), 2),
            "max": max(vals), "samples": len(vals),
        }

    reachable = loss is not None and loss < 100
    return {
        "host": host,
        "command": " ".join(cmd),
        "reachable": reachable,
        "packet_loss": loss if loss is not None else "n/a",
        "rtt": rtt_stats,
        "raw": "\n".join(lines[:25]),
    }


# ---------------------------------------------------------------------------
# Traceroute
# ---------------------------------------------------------------------------

def traceroute(host: str, max_hops: int = 20) -> dict:
    host = host.strip()
    if not host:
        return {"error": "Host is required."}
    max_hops = max(3, min(int(max_hops or 20), 30))

    import platform
    system = platform.system().lower()
    if system == "windows":
        cmd = ["tracert", "-h", str(max_hops), host]
    else:
        cmd = ["traceroute", "-m", str(max_hops), "-w", "2", host]

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    except FileNotFoundError:
        return {"error": "traceroute utility not available on this system."}
    except subprocess.TimeoutExpired:
        return {"error": "traceroute timed out."}

    output = proc.stdout + proc.stderr
    lines = [l for l in output.splitlines() if l.strip()][:max_hops + 5]
    return {"host": host, "hops": len(lines), "raw": "\n".join(lines)}


# ---------------------------------------------------------------------------
# DNS Lookup
# ---------------------------------------------------------------------------

def dns_lookup(host: str) -> dict:
    host = host.strip().replace("https://", "").replace("http://", "").rstrip("/")
    if not host:
        return {"error": "Domain is required."}

    resolver = dns.resolver.Resolver()
    resolver.timeout = 4
    resolver.lifetime = 6

    result = {"host": host, "records": {}}

    try:
        ans = resolver.resolve(host, "A")
        result["records"]["A"] = [r.to_text() for r in ans]
    except Exception as e:
        result["records"]["A"] = _dns_err(e)
    try:
        ans = resolver.resolve(host, "AAAA")
        result["records"]["AAAA"] = [r.to_text() for r in ans]
    except Exception as e:
        result["records"]["AAAA"] = _dns_err(e)
    try:
        ans = resolver.resolve(host, "MX")
        result["records"]["MX"] = [r.to_text() for r in ans]
    except Exception as e:
        result["records"]["MX"] = _dns_err(e)
    try:
        ans = resolver.resolve(host, "NS")
        result["records"]["NS"] = [r.to_text() for r in ans]
    except Exception as e:
        result["records"]["NS"] = _dns_err(e)
    try:
        ans = resolver.resolve(host, "TXT")
        result["records"]["TXT"] = [r.to_text() for r in ans][:10]
    except Exception as e:
        result["records"]["TXT"] = _dns_err(e)
    try:
        ans = resolver.resolve(host, "CNAME")
        result["records"]["CNAME"] = [r.to_text() for r in ans]
    except Exception as e:
        result["records"]["CNAME"] = _dns_err(e)
    try:
        ans = resolver.resolve(host, "SOA")
        result["records"]["SOA"] = [r.to_text() for r in ans]
    except Exception as e:
        result["records"]["SOA"] = _dns_err(e)

    return result


def _dns_err(e):
    code = getattr(e, "rcode", None)
    if code is not None:
        return f"No record (rcode: {code})"
    return "No record"


# ---------------------------------------------------------------------------
# Subdomain Finder
# ---------------------------------------------------------------------------

def subdomain_finder(domain: str, wordlist: str = "top100") -> dict:
    domain = domain.strip().replace("https://", "").replace("http://", "").rstrip("/")
    if not domain:
        return {"error": "Domain is required."}
    if not re.fullmatch(r"([a-z0-9-]+\.)+[a-z]{2,}", domain, re.I):
        return {"error": "Invalid domain format. Example: example.com"}

    wordlist_file = data_path("subdomains.txt")
    try:
        with open(wordlist_file) as f:
            subs = [l.strip().lower() for l in f if l.strip() and not l.startswith("#")]
    except OSError:
        return {"error": "Subdomain wordlist not found."}

    found = []
    total = len(subs) + 1
    start = time.time()

    def check(name):
        target = f"{name}.{domain}"
        try:
            answers = dns.resolver.resolve(target, "A", lifetime=3)
            ips = sorted({r.to_text() for r in answers})
            return target, ips
        except Exception:
            return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=100) as ex:
        futures = [ex.submit(check, s) for s in subs]
        try:
            answers = dns.resolver.resolve(domain, "A", lifetime=3)
            found.append({"subdomain": domain, "ips": sorted({r.to_text() for r in answers})})
        except Exception:
            pass
        for fut in concurrent.futures.as_completed(futures):
            res = fut.result()
            if res:
                found.append({"subdomain": res[0], "ips": res[1]})

    found.sort(key=lambda x: x["subdomain"])
    return {
        "domain": domain,
        "tested": total,
        "found_count": len(found),
        "found": found,
        "elapsed": round(time.time() - start, 2),
    }


# ---------------------------------------------------------------------------
# IP Geolocation (ip-api.com - free, no API key)
# ---------------------------------------------------------------------------

def ip_lookup(query: str) -> dict:
    query = query.strip()
    if not query:
        return {"error": "IP address or domain is required."}

    # resolve domain to IP first
    target = query
    if not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", query):
        try:
            target = socket.gethostbyname(query)
        except socket.gaierror:
            return {"error": f"Could not resolve: {query}"}

    try:
        resp = requests.get(
            f"http://ip-api.com/json/{target}?fields=status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,query",
            timeout=10,
            headers={"User-Agent": "NanoTor-Lab"},
        )
        data = resp.json()
    except Exception as exc:
        return {"error": f"Geolocation API error: {exc}"}

    if data.get("status") != "success":
        return {"error": data.get("message", "Lookup failed.")}

    return {
        "query": query,
        "ip": data.get("query"),
        "country": data.get("country"),
        "country_code": data.get("countryCode"),
        "region": data.get("regionName"),
        "city": data.get("city"),
        "zip": data.get("zip"),
        "lat": data.get("lat"),
        "lon": data.get("lon"),
        "timezone": data.get("timezone"),
        "isp": data.get("isp"),
        "org": data.get("org"),
        "as": data.get("as"),
    }


# ---------------------------------------------------------------------------
# WHOIS
# ---------------------------------------------------------------------------

def whois_lookup(query: str, timeout: float = 12) -> dict:
    query = query.strip()
    if not query:
        return {"error": "Domain or IP is required."}

    server = None
    try:
        # IANA referral for generic TLDs
        tld = query.rsplit(".", 1)[-1] if "." in query else None
        if tld:
            server = _whois_query("whois.iana.org", f"{tld}\r\n", timeout)
            m = re.search(r"refer:\s*(\S+)", server, re.I)
            if m:
                server_addr = m.group(1).strip()
                server = server_addr
            else:
                server = None
    except Exception:
        server = None

    if not server:
        # fallback heuristics for common TLDs
        tld = query.rsplit(".", 1)[-1].lower() if "." in query else ""
        fallbacks = {
            "com": "whois.verisign-grs.com",
            "net": "whois.verisign-grs.com",
            "org": "whois.pir.org",
            "io": "whois.nic.io",
            "dev": "whois.nic.google",
            "app": "whois.nic.google",
        }
        server = fallbacks.get(tld, "whois.iana.org")

    try:
        raw = _whois_query(server, f"{query}\r\n", timeout)
    except Exception as exc:
        return {"error": f"WHOIS query failed: {exc}"}

    text = raw.replace("\x00", "").strip()
    if not text or "No match" in text or "NOT FOUND" in text.upper():
        return {"query": query, "registered": False, "raw": text[:3000] or "No WHOIS record returned."}

    return {"query": query, "registered": True, "server": server, "raw": text[:6000]}


def _whois_query(server, request, timeout):
    import socket as s
    sock = s.socket(s.AF_INET, s.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((server, 43))
        sock.sendall(request.encode("ascii", errors="ignore"))
        data = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
            if len(data) > 200000:
                break
        return data.decode("utf-8", errors="replace")
    finally:
        sock.close()
