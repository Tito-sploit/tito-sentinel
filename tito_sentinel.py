#!/usr/bin/env python3
# TITO SENTINEL ULTIMATE 1.0
# Defensive website security assessment
# Python standard library only

import os
import re
import ssl
import json
import time
import socket
import hashlib
import urllib.request
import urllib.error
import urllib.parse
import http.cookiejar
from datetime import datetime, timezone
from html.parser import HTMLParser
from html import escape
from collections import deque

VERSION = "1.0"
USER_AGENT = "TITO-Sentinel/1.0 (Authorized Security Assessment)"
TIMEOUT = 12
DELAY = 0.8
MAX_BODY = 1_000_000

LEVELS = {
    1: {"pages": 5,  "paths": 0,  "methods": False},
    2: {"pages": 15, "paths": 8,  "methods": False},
    3: {"pages": 30, "paths": 20, "methods": False},
    4: {"pages": 50, "paths": 30, "methods": True},
    5: {"pages": 80, "paths": 45, "methods": True},
}

COMMON_PATHS = [
    "/robots.txt", "/sitemap.xml", "/.well-known/security.txt",
    "/security.txt", "/.well-known/", "/api/", "/swagger/",
    "/swagger.json", "/openapi.json", "/api-docs/",
    "/admin/", "/login", "/signin", "/register",
    "/.git/HEAD", "/.env", "/backup/", "/backups/",
    "/phpinfo.php", "/server-status", "/crossdomain.xml",
    "/clientaccesspolicy.xml", "/manifest.json",
    "/wp-login.php", "/wp-json/", "/xmlrpc.php",
    "/composer.json", "/package.json", "/README.md",
    "/config.json", "/debug", "/health", "/status",
    "/actuator/health", "/graphql"
]

SECURITY_HEADERS = {
    "strict-transport-security": (
        "High", "HSTS header is missing on HTTPS response."
    ),
    "content-security-policy": (
        "Medium", "Content Security Policy is missing."
    ),
    "x-content-type-options": (
        "Low", "X-Content-Type-Options header is missing."
    ),
    "x-frame-options": (
        "Medium", "X-Frame-Options header is missing."
    ),
    "referrer-policy": (
        "Low", "Referrer-Policy header is missing."
    ),
    "permissions-policy": (
        "Low", "Permissions-Policy header is missing."
    ),
}

results = []
visited = set()
request_count = 0
start_time = None
base_url = ""
base_host = ""
output_dir = ""


def now():
    return datetime.now(timezone.utc).isoformat()


def add_result(category, name, status, severity="Info",
               evidence="", recommendation=""):
    item = {
        "time": now(),
        "category": category,
        "name": name,
        "status": status,
        "severity": severity,
        "evidence": str(evidence)[:2000],
        "recommendation": recommendation
    }
    results.append(item)

    symbols = {
        "FOUND": "[!]",
        "PASS": "[+]",
        "INFO": "[i]",
        "ERROR": "[-]",
        "NOT_CHECKED": "[?]"
    }
    print(
        f"{symbols.get(status, '[i]')} "
        f"{severity:<8} {name}: {str(evidence)[:130]}"
    )


class SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Allow redirects only to the original hostname."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urlparse(newurl)
        original = urllib.parse.urlparse(req.full_url)

        if target.hostname != original.hostname:
            raise urllib.error.HTTPError(
                newurl, code, "Cross-host redirect blocked",
                headers, fp
            )

        return super().redirect_request(
            req, fp, code, msg, headers, newurl
        )


cookie_jar = http.cookiejar.CookieJar()

opener = urllib.request.build_opener(
    urllib.request.HTTPSHandler(
        context=ssl.create_default_context()
    ),
    urllib.request.HTTPCookieProcessor(cookie_jar),
    SafeRedirectHandler()
)


def normalize_url(url):
    url = url.strip()

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urllib.parse.urlparse(url)

    if not parsed.hostname:
        raise ValueError("Invalid website URL")

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS are supported")

    if parsed.username or parsed.password:
        raise ValueError("URLs containing credentials are not accepted")

    return urllib.parse.urlunparse((
        parsed.scheme,
        parsed.netloc,
        parsed.path or "/",
        "",
        parsed.query,
        ""
    ))


def in_scope(url):
    try:
        return (
            urllib.parse.urlparse(url).hostname == base_host
        )
    except Exception:
        return False


def fetch(url, method="GET"):
    global request_count

    if not in_scope(url):
        return None, None, b"", "Out of scope"

    request_count += 1

    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "*/*",
            "Connection": "close"
        },
        method=method
    )

    time.sleep(DELAY)

    try:
        with opener.open(req, timeout=TIMEOUT) as response:
            body = b""

            if method == "GET":
                body = response.read(MAX_BODY)

            return (
                response.status,
                dict(response.headers.items()),
                body,
                response.geturl()
            )

    except urllib.error.HTTPError as e:
        body = b""

        try:
            if method == "GET":
                body = e.read(MAX_BODY)
        except Exception:
            pass

        return e.code, dict(e.headers.items()), body, str(e)

    except Exception as e:
        return None, None, b"", str(e)


class LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = set()
        self.forms = 0
        self.password_fields = 0
        self.external_scripts = 0
        self.mixed_content = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)

        if tag == "a" and attrs.get("href"):
            self.links.add(attrs["href"])

        if tag == "form":
            self.forms += 1

        if tag == "input":
            if attrs.get("type", "").lower() == "password":
                self.password_fields += 1

        if tag == "script" and attrs.get("src"):
            self.external_scripts += 1

        for key in ("src", "href", "action"):
            value = attrs.get(key, "")

            if isinstance(value, str) and value.startswith("http://"):
                self.mixed_content.append(value)


def check_dns():
    print("\n[DNS] Checking domain resolution...")

    try:
        addresses = sorted({
            item[4][0]
            for item in socket.getaddrinfo(
                base_host, None, type=socket.SOCK_STREAM
            )
        })

        add_result(
            "DNS", "DNS Resolution", "PASS",
            evidence=", ".join(addresses)
        )

    except Exception as e:
        add_result(
            "DNS", "DNS Resolution", "ERROR",
            severity="Info", evidence=str(e)
        )


def check_tls():
    print("\n[TLS] Checking certificate...")

    if not base_url.startswith("https://"):
        add_result(
            "TLS", "HTTPS", "FOUND", "High",
            "The supplied URL uses HTTP instead of HTTPS.",
            "Enable HTTPS and redirect HTTP traffic to HTTPS."
        )
        return

    try:
        context = ssl.create_default_context()

        with socket.create_connection(
            (base_host, 443), timeout=TIMEOUT
        ) as sock:
            with context.wrap_socket(
                sock, server_hostname=base_host
            ) as secure:
                cert = secure.getpeercert()
                cipher = secure.cipher()

                add_result(
                    "TLS", "Certificate Validation", "PASS",
                    evidence="Certificate accepted by system trust store."
                )

                add_result(
                    "TLS", "TLS Protocol", "PASS",
                    evidence=secure.version()
                )

                if cipher:
                    add_result(
                        "TLS", "Cipher Suite", "INFO",
                        evidence=str(cipher)
                    )

                add_result(
                    "TLS", "Certificate Expiration", "INFO",
                    evidence=cert.get("notAfter", "Not provided")
                )

    except Exception as e:
        add_result(
            "TLS", "TLS Connection", "FOUND", "High",
            str(e),
            "Review certificate validity, hostname and TLS configuration."
        )


def check_headers(headers, url):
    print("\n[HTTP] Checking security headers...")

    if not headers:
        add_result(
            "HTTP", "Security Headers", "ERROR",
            evidence="No HTTP response headers available."
        )
        return

    normalized = {
        k.lower(): v for k, v in headers.items()
    }

    is_https = url.startswith("https://")

    for header, details in SECURITY_HEADERS.items():
        severity, description = details

        if header == "strict-transport-security" and not is_https:
            continue

        value = normalized.get(header)

        if value:
            add_result(
                "HTTP Headers", header, "PASS",
                evidence=value
            )
        else:
            add_result(
                "HTTP Headers", header, "FOUND",
                severity,
                description,
                f"Configure the {header} response header appropriately."
            )

    server = normalized.get("server")

    if server:
        add_result(
            "Information Disclosure", "Server Banner", "INFO",
            evidence=server,
            recommendation="Avoid exposing unnecessary server version details."
        )

    powered = normalized.get("x-powered-by")

    if powered:
        add_result(
            "Information Disclosure", "X-Powered-By", "FOUND",
            "Low", powered,
            "Remove unnecessary technology disclosure headers."
        )


def check_cookies():
    print("\n[COOKIE] Checking cookie attributes...")

    if not list(cookie_jar):
        add_result(
            "Cookies", "Cookie Inspection", "INFO",
            evidence="No cookies were collected during the initial request."
        )
        return

    for cookie in cookie_jar:
        flags = []

        if cookie.secure:
            flags.append("Secure")
        else:
            add_result(
                "Cookies", f"Cookie {cookie.name}: Secure",
                "FOUND", "Medium",
                "Secure flag is absent.",
                "Set Secure for cookies used over HTTPS."
            )

        if cookie.has_nonstandard_attr("HttpOnly"):
            flags.append("HttpOnly")
        else:
            add_result(
                "Cookies", f"Cookie {cookie.name}: HttpOnly",
                "FOUND", "Low",
                "HttpOnly attribute not observed.",
                "Use HttpOnly where JavaScript access is unnecessary."
            )

        same_site = cookie.get_nonstandard_attr("SameSite")

        if same_site:
            flags.append("SameSite=" + str(same_site))
        else:
            add_result(
                "Cookies", f"Cookie {cookie.name}: SameSite",
                "INFO",
                evidence="SameSite attribute not observed."
            )

        add_result(
            "Cookies", f"Cookie {cookie.name}",
            "INFO", evidence=", ".join(flags) or "No security attributes observed."
        )


def check_robots_sitemap():
    print("\n[DISCOVERY] Checking public discovery files...")

    for path in ("/robots.txt", "/sitemap.xml",
                 "/.well-known/security.txt"):
        url = urllib.parse.urljoin(base_url, path)
        status, headers, body, info = fetch(url)

        if status is None:
            add_result(
                "Discovery", path, "ERROR", evidence=info
            )
        elif status == 200:
            add_result(
                "Discovery", path, "PASS",
                evidence=f"HTTP 200; {len(body)} bytes"
            )
        else:
            add_result(
                "Discovery", path, "INFO",
                evidence=f"HTTP {status}"
            )


def analyze_html(url, body):
    parser = LinkParser()

    try:
        text = body.decode("utf-8", errors="replace")
        parser.feed(text)
    except Exception:
        return

    if parser.forms:
        add_result(
            "Web Analysis", "HTML Forms", "INFO",
            evidence=f"{parser.forms} form(s) found. Forms were not submitted."
        )

    if parser.password_fields:
        add_result(
            "Web Analysis", "Password Inputs", "INFO",
            evidence=f"{parser.password_fields} password input(s) found."
        )

    if parser.mixed_content and url.startswith("https://"):
        add_result(
            "Web Analysis", "Mixed Content References", "FOUND",
            "Medium",
            f"{len(parser.mixed_content)} HTTP resource reference(s) found.",
            "Load all page resources over HTTPS."
        )

    for link in parser.links:
        absolute = urllib.parse.urljoin(url, link)
        parsed = urllib.parse.urlparse(absolute)

        if parsed.scheme in ("http", "https") and in_scope(absolute):
            clean = urllib.parse.urlunparse((
                parsed.scheme, parsed.netloc, parsed.path or "/",
                "", parsed.query, ""
            ))
            if clean not in visited:
                yield clean


def crawl(max_pages):
    print("\n[CRAWLER] Crawling same-host pages...")

    queue = deque([base_url])

    while queue and len(visited) < max_pages:
        url = queue.popleft()

        if url in visited or not in_scope(url):
            continue

        visited.add(url)

        status, headers, body, info = fetch(url)

        if status is None:
            add_result(
                "Crawler", url, "ERROR", evidence=info
            )
            continue

        add_result(
            "Crawler", url, "INFO",
            evidence=f"HTTP {status}; {len(body)} bytes"
        )

        content_type = ""

        if headers:
            content_type = headers.get("Content-Type", "").lower()

        if "text/html" in content_type or body[:20].lower().find(b"<html") >= 0:
            for link in analyze_html(url, body):
                if link not in visited and len(queue) < max_pages * 2:
                    queue.append(link)


def check_common_paths(limit):
    print("\n[PATH AUDIT] Checking selected public paths...")

    for path in COMMON_PATHS[:limit]:
        url = urllib.parse.urljoin(base_url, path)

        status, headers, body, info = fetch(url, method="GET")

        if status is None:
            add_result(
                "Path Audit", path, "ERROR", evidence=info
            )
            continue

        if status == 200:
            severity = "Info"
            evidence = f"HTTP 200; {len(body)} bytes"

            if path in ("/.env", "/.git/HEAD",
                        "/server-status", "/phpinfo.php"):
                severity = "High"

                add_result(
                    "Path Audit", path, "FOUND", severity,
                    evidence,
                    "Review whether this resource should be publicly accessible."
                )
            else:
                add_result(
                    "Path Audit", path, "INFO",
                    evidence=evidence
                )

        elif status in (401, 403):
            add_result(
                "Path Audit", path, "INFO",
                evidence=f"HTTP {status}; access restricted."
            )

        elif status == 404:
            add_result(
                "Path Audit", path, "PASS",
                evidence="HTTP 404"
            )

        else:
            add_result(
                "Path Audit", path, "INFO",
                evidence=f"HTTP {status}"
            )


def check_http_methods():
    print("\n[METHODS] Checking HTTP method responses...")

    for method in ("HEAD", "OPTIONS"):
        status, headers, body, info = fetch(
            base_url, method=method
        )

        if status is None:
            add_result(
                "HTTP Methods", method, "ERROR",
                evidence=info
            )
        else:
            allowed = ""

            if headers:
                allowed = headers.get("Allow", "")

            add_result(
                "HTTP Methods", method, "INFO",
                evidence=f"HTTP {status}; Allow={allowed or 'Not disclosed'}"
            )


def analyze_server_response(headers, body):
    if not headers:
        return

    content_type = headers.get("Content-Type", "")

    if "text/html" in content_type.lower():
        sample = body.decode("utf-8", errors="replace")[:100000]

        if re.search(r"Index of /", sample, re.I):
            add_result(
                "Configuration", "Directory Listing Indicator",
                "FOUND", "Medium",
                "The response contains an 'Index of /' indicator.",
                "Disable directory listing where it is not required."
            )


def make_summary():
    summary = {
        "total": len(results),
        "found": sum(x["status"] == "FOUND" for x in results),
        "passed": sum(x["status"] == "PASS" for x in results),
        "errors": sum(x["status"] == "ERROR" for x in results),
        "info": sum(x["status"] == "INFO" for x in results),
        "not_checked": sum(x["status"] == "NOT_CHECKED" for x in results)
    }

    return summary


def write_reports(level):
    print("\n[REPORT] Creating reports...")

    summary = make_summary()

    report = {
        "product": "TITO Sentinel",
        "version": VERSION,
        "target": base_url,
        "hostname": base_host,
        "scan_level": level,
        "scan_level_name": [
            "", "Routine", "Advanced", "Vulnerability Assessment",
            "Professional Validation", "Ultimate Assessment"
        ][level],
        "start_time": start_time,
        "end_time": now(),
        "requests_sent": request_count,
        "pages_crawled": len(visited),
        "summary": summary,
        "limitations": [
            "This is an automated assessment, not a guarantee of security.",
            "No destructive tests were performed.",
            "No forms were submitted.",
            "No authentication bypass or exploit payloads were used.",
            "Only the supplied hostname was assessed.",
            "A missing finding does not prove that a vulnerability is absent.",
            "Some findings require manual verification."
        ],
        "findings": results
    }

    json_path = os.path.join(output_dir, "report.json")

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    rows = ""

    for item in results:
        rows += (
            "<tr>"
            f"<td>{escape(item['category'])}</td>"
            f"<td>{escape(item['name'])}</td>"
            f"<td>{escape(item['status'])}</td>"
            f"<td>{escape(item['severity'])}</td>"
            f"<td>{escape(item['evidence'])}</td>"
            f"<td>{escape(item['recommendation'])}</td>"
            "</tr>"
        )

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>TITO Sentinel Report</title>
<style>
body {{
    background:#080d18;color:#e8f1ff;
    font-family:Arial,sans-serif;margin:25px;
}}
h1,h2 {{color:#20baff}}
.card {{
    display:inline-block;background:#111d30;
    padding:15px;margin:5px;border-radius:10px;
}}
table {{
    border-collapse:collapse;width:100%;
    margin-top:20px;font-size:13px;
}}
th,td {{
    border:1px solid #263b59;padding:10px;
    text-align:left;vertical-align:top;
    overflow-wrap:anywhere;
}}
th {{background:#123456;color:#fff}}
tr:nth-child(even) {{background:#101a2b}}
.note {{
    background:#17253a;padding:15px;
    border-left:4px solid #20baff;
}}
</style>
</head>
<body>
<h1>TITO SENTINEL</h1>
<h2>Website Security Assessment Report</h2>
<div class="note">
<b>Target:</b> {escape(base_url)}<br>
<b>Level:</b> {level}<br>
<b>Started:</b> {escape(start_time)}<br>
<b>Finished:</b> {escape(report['end_time'])}<br>
<b>Requests:</b> {request_count}<br>
<b>Pages crawled:</b> {len(visited)}
</div>
<div class="card">Total: {summary['total']}</div>
<div class="card">Findings: {summary['found']}</div>
<div class="card">Passed: {summary['passed']}</div>
<div class="card">Errors: {summary['errors']}</div>
<h2>Detailed Findings</h2>
<table>
<thead><tr>
<th>Category</th><th>Test</th><th>Status</th>
<th>Severity</th><th>Evidence</th><th>Recommendation</th>
</tr></thead>
<tbody>{rows}</tbody>
</table>
<h2>Assessment Limitations</h2>
<ul>
{''.join('<li>'+escape(x)+'</li>' for x in report['limitations'])}
</ul>
<p>TITO Sentinel {VERSION} | Generated {escape(report['end_time'])}</p>
</body>
</html>
"""

    html_path = os.path.join(output_dir, "report.html")

    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html)

    log_path = os.path.join(output_dir, "scan.log")

    with open(log_path, "w", encoding="utf-8") as f:
        for item in results:
            f.write(json.dumps(item, ensure_ascii=False) + "\n")

    print("\nReports saved:")
    print(json_path)
    print(html_path)
    print(log_path)

    print("\nSUMMARY")
    for key, value in summary.items():
        print(f"{key}: {value}")


def main():
    global base_url, base_host, output_dir, start_time

    print("=" * 55)
    print("       TITO SENTINEL ULTIMATE")
    print("       Website Security Scanner")
    print("       Version", VERSION)
    print("=" * 55)

    print("\nUse this tool only on websites you are authorized to assess.")

    raw_url = input("\nEnter website URL: ").strip()

    try:
        base_url = normalize_url(raw_url)
        base_host = urllib.parse.urlparse(base_url).hostname
    except Exception as e:
        print("Invalid URL:", e)
        return

    print("\nSelect scan level:")
    print("1 - Routine detailed scan")
    print("2 - Advanced scan")
    print("3 - Extended vulnerability assessment")
    print("4 - Professional non-destructive validation")
    print("5 - Ultimate deep assessment")

    try:
        level = int(input("\nScan level (1-5): ").strip())
        if level not in LEVELS:
            raise ValueError
    except ValueError:
        print("Please select a level from 1 to 5.")
        return

    print("\nAuthorization confirmation:")
    confirmation = input(
        "Do you have written authorization for this target? (YES/NO): "
    ).strip()

    if confirmation.upper() != "YES":
        print("Assessment cancelled.")
        return

    print("\nTarget:", base_url)
    print("Hostname:", base_host)
    print("Level:", level)

    confirm = input(
        "\nStart assessment? Type START: "
    ).strip()

    if confirm != "START":
        print("Cancelled.")
        return

    start_time = now()

    safe_name = re.sub(r"[^a-zA-Z0-9_.-]", "_", base_host)
    folder_name = datetime.now().strftime("%Y%m%d_%H%M%S")
    output_dir = os.path.join(
        os.getcwd(), "reports", safe_name + "_" + folder_name
    )

    os.makedirs(output_dir, exist_ok=True)

    settings = LEVELS[level]

    print("\nStarting TITO Sentinel...\n")

    check_dns()
    check_tls()

    status, headers, body, info = fetch(base_url)

    if status is None:
        add_result(
            "Connection", "Website Connection", "ERROR",
            evidence=info
        )
        write_reports(level)
        return

    add_result(
        "Connection", "Website Connection", "PASS",
        evidence=f"HTTP {status}; final URL: {info}"
    )

    check_headers(headers, base_url)
    check_cookies()
    analyze_server_response(headers, body)

    check_robots_sitemap()

    crawl(settings["pages"])

    if settings["paths"]:
        check_common_paths(settings["paths"])

    if settings["methods"]:
        check_http_methods()

    write_reports(level)

    print("\nAssessment completed.")
    print("Remember: automated results require professional review.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nScan interrupted by user.")
    except Exception as e:
        print("\nUnexpected error:", str(e))
