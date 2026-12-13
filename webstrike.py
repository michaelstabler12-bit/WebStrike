
# ==========================================
# WEBSTRIKE
# Web Application Security Assessment Tool
# Developer: Michael Stabler
# Version: 1.0
# ==========================================

import os
import sys
import json
import ssl
import socket
import time
import re
import hashlib
import ipaddress
import threading

import urllib.request
import urllib.error
import urllib.parse

from datetime import datetime, timezone
from http.cookies import SimpleCookie
from collections import Counter

# ==========================================
# PROJECT CONFIGURATION
# ==========================================

APP_NAME = "WebStrike"
VERSION = "1.0"
DEVELOPER = "Michael Stabler"

MAX_REQUEST_TIMEOUT = 10
MAX_RESPONSE_SIZE = 1000000

# Only these ports will be checked.
APPROVED_PORTS = [
    80,
    443,
    8080,
    8443,
    8000
]

# ==========================================
# STORAGE LOCATIONS
# ==========================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DATA_DIR = os.path.join(BASE_DIR, "webstrike_data")

REPORT_DIR = os.path.join(DATA_DIR, "reports")

EVIDENCE_DIR = os.path.join(DATA_DIR, "evidence")

SETTINGS_FILE = os.path.join(DATA_DIR, "settings.json")

TARGETS_FILE = os.path.join(DATA_DIR, "targets.json")

FINDINGS_FILE = os.path.join(DATA_DIR, "findings.json")

HISTORY_FILE = os.path.join(DATA_DIR, "scan_history.json")

# ==========================================
# CREATE REQUIRED FOLDERS
# ==========================================

os.makedirs(DATA_DIR, exist_ok=True)

os.makedirs(REPORT_DIR, exist_ok=True)

os.makedirs(EVIDENCE_DIR, exist_ok=True)

# ==========================================
# GLOBAL APPLICATION DATA
# ==========================================

targets = []

findings = []

scan_history = []

settings = {
    "timeout": MAX_REQUEST_TIMEOUT,
    "max_response_size": MAX_RESPONSE_SIZE,
    "user_agent": "WebStrike-Security-Scanner/1.0",
    "authorized_testing_only": True
}

scan_lock = threading.RLock()

active_scan = False




# ==========================================
# STORAGE AND EVENT LOGGING
# ==========================================

def load_json(file_path, default_value):
    """Load JSON data safely."""

    try:
        if os.path.exists(file_path):
            with open(file_path, "r", encoding="utf-8") as file:
                return json.load(file)

    except (json.JSONDecodeError, OSError) as error:
        print("Storage loading error:", error)

    return default_value


def save_json(file_path, data):
    """Save JSON data safely."""

    try:
        temporary_file = file_path + ".tmp"

        with open(temporary_file, "w", encoding="utf-8") as file:
            json.dump(data, file, indent=4)

        os.replace(temporary_file, file_path)

        return True

    except (OSError, TypeError) as error:
        print("Storage saving error:", error)
        return False


# ==========================================
# LOAD APPLICATION DATA
# ==========================================

def load_application_data():

    global targets
    global findings
    global scan_history
    global settings

    targets = load_json(TARGETS_FILE, [])
    findings = load_json(FINDINGS_FILE, [])
    scan_history = load_json(HISTORY_FILE, [])

    saved_settings = load_json(SETTINGS_FILE, {})

    if isinstance(saved_settings, dict):
        settings.update(saved_settings)

    if not isinstance(targets, list):
        targets = []

    if not isinstance(findings, list):
        findings = []

    if not isinstance(scan_history, list):
        scan_history = []


# ==========================================
# SAVE APPLICATION DATA
# ==========================================

def save_application_data():

    with scan_lock:

        save_json(TARGETS_FILE, targets)
        save_json(FINDINGS_FILE, findings)
        save_json(HISTORY_FILE, scan_history)
        save_json(SETTINGS_FILE, settings)


# ==========================================
# EVENT LOGGING
# ==========================================

def log_event(event_type, message):

    event = {
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "type": event_type,

        "message": str(message)
    }

    log_path = os.path.join(
        DATA_DIR,
        "activity_log.json"
    )

    with scan_lock:

        events = load_json(log_path, [])

        if not isinstance(events, list):
            events = []

        events.append(event)

        events = events[-1000:]

        save_json(log_path, events)


# ==========================================
# FINDING STORAGE
# ==========================================

def save_finding(
    target,
    category,
    title,
    severity,
    description,
    recommendation
):

    finding = {

        "id": hashlib.sha256(
            (
                str(target)
                + str(title)
                + datetime.now().isoformat()
            ).encode()
        ).hexdigest()[:12],

        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "target": target,

        "category": category,

        "title": title,

        "severity": severity,

        "description": description,

        "recommendation": recommendation

    }

    with scan_lock:

        findings.append(finding)

        save_json(FINDINGS_FILE, findings)

    log_event(
        "FINDING",
        title + " - " + severity
    )

    return finding


# ==========================================
# SCAN HISTORY
# ==========================================

def record_scan(target, status, finding_count):

    record = {

        "target": target,

        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "status": status,

        "finding_count": finding_count

    }

    with scan_lock:

        scan_history.append(record)

        save_json(HISTORY_FILE, scan_history)




# ==========================================
# 
# TARGET MANAGER AND AUTHORIZATION
# ==========================================

def normalize_target(url):

    url = url.strip()

    if not url:
        return None

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    try:

        parsed = urllib.parse.urlsplit(url)

        if parsed.scheme not in ("http", "https"):
            return None

        if not parsed.hostname:
            return None

        if parsed.username or parsed.password:
            return None

        hostname = parsed.hostname.lower().rstrip(".")

        if len(hostname) > 253:
            return None

        try:
            ipaddress.ip_address(hostname)

        except ValueError:

            labels = hostname.split(".")

            if len(labels) < 2:
                return None

            for label in labels:

                if (
                    not label
                    or len(label) > 63
                    or not re.fullmatch(
                        r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?",
                        label
                    )
                ):
                    return None

        port = parsed.port

        if port is not None and not (1 <= port <= 65535):
            return None

        return urllib.parse.urlunsplit((
            parsed.scheme,
            parsed.netloc.lower(),
            parsed.path or "/",
            parsed.query,
            ""
        ))

    except ValueError:
        return None


# ==========================================
# TARGET AUTHORIZATION
# ==========================================

def add_target():

    print("\n========== ADD AUTHORIZED TARGET ==========")

    raw_url = input("Enter website URL: ").strip()

    target_url = normalize_target(raw_url)

    if not target_url:

        print("[ERROR] Invalid website address.")
        return

    print("\nTarget:", target_url)

    print("\nIMPORTANT:")
    print("You must own this website or have")
    print("explicit permission to assess it.")

    confirmation = input(
        "\nDo you have authorization? (YES/NO): "
    ).strip().upper()

    if confirmation != "YES":

        print("[BLOCKED] Authorization not confirmed.")
        return

    # Store the exact approved URL.
    if any(
        item.get("url") == target_url
        for item in targets
        if isinstance(item, dict)
    ):

        print("[INFO] Target already registered.")
        return

    target = {

        "id": hashlib.sha256(
            target_url.encode()
        ).hexdigest()[:12],

        "url": target_url,

        "authorized": True,

        "added": datetime.now(
            timezone.utc
        ).isoformat()

    }

    with scan_lock:

        targets.append(target)

        save_json(TARGETS_FILE, targets)

    log_event(
        "TARGET_ADDED",
        "Authorized target registered: " + target_url
    )

    print("\n[SUCCESS] Target registered.")


# ==========================================
# LIST REGISTERED TARGETS
# ==========================================

def list_targets():

    print("\n========== REGISTERED TARGETS ==========")

    if not targets:

        print("No targets registered.")
        return

    for index, target in enumerate(targets, start=1):

        if not isinstance(target, dict):
            continue

        print("\nTarget:", index)

        print("URL:", target.get("url", "Unknown"))

        print(
            "Authorization:",
            "CONFIRMED" if target.get("authorized") else "NOT CONFIRMED"
        )

        print("ID:", target.get("id", "Unknown"))


# ==========================================
# CHECK TARGET AUTHORIZATION
# ==========================================

def is_target_authorized(url):

    normalized = normalize_target(url)

    if not normalized:
        return False

    for target in targets:

        if not isinstance(target, dict):
            continue

        if (
            target.get("url") == normalized
            and target.get("authorized") is True
        ):

            return True

    return False


# ==========================================
# REMOVE REGISTERED TARGET
# ==========================================

def remove_target():

    list_targets()

    if not targets:
        return

    choice = input(
        "\nEnter target number to remove: "
    ).strip()

    if not choice.isdigit():
        print("[ERROR] Enter a valid number.")
        return

    index = int(choice) - 1

    if index < 0 or index >= len(targets):
        print("[ERROR] Target not found.")
        return

    removed = targets.pop(index)

    save_json(TARGETS_FILE, targets)

    log_event(
        "TARGET_REMOVED",
        removed.get("url", "Unknown")
    )

    print("[SUCCESS] Target removed.")





# ==========================================
#
# DNS RECONNAISSANCE
# ==========================================

def resolve_domain(hostname):

    results = {
        "hostname": hostname,
        "ipv4": [],
        "ipv6": [],
        "errors": []
    }

    try:

        addresses = socket.getaddrinfo(
            hostname,
            None,
            socket.AF_UNSPEC,
            socket.SOCK_STREAM
        )

        for address in addresses:

            ip = address[4][0]

            try:

                parsed_ip = ipaddress.ip_address(ip)

                if parsed_ip.version == 4:

                    if ip not in results["ipv4"]:
                        results["ipv4"].append(ip)

                elif parsed_ip.version == 6:

                    if ip not in results["ipv6"]:
                        results["ipv6"].append(ip)

            except ValueError:
                continue

    except socket.gaierror as error:

        results["errors"].append(str(error))

    return results


# ==========================================
# DNS RECONNAISSANCE SCAN
# ==========================================

def dns_reconnaissance():

    print("\n========== DNS RECONNAISSANCE ==========")

    list_targets()

    if not targets:
        return

    choice = input(
        "\nSelect authorized target number: "
    ).strip()

    if not choice.isdigit():
        print("[ERROR] Invalid selection.")
        return

    index = int(choice) - 1

    if index < 0 or index >= len(targets):
        print("[ERROR] Target not found.")
        return

    target = targets[index]

    if not target.get("authorized"):

        print("[BLOCKED] Target is not authorized.")
        return

    url = normalize_target(target.get("url", ""))

    if not url:
        print("[ERROR] Invalid registered URL.")
        return

    parsed = urllib.parse.urlsplit(url)

    hostname = parsed.hostname

    print("\nTarget hostname:", hostname)

    print("\nResolving domain...")

    results = resolve_domain(hostname)

    print("\n========== RESULTS ==========")

    print("Hostname:", results["hostname"])

    print("\nIPv4 addresses:")

    if results["ipv4"]:

        for address in results["ipv4"]:
            print(" -", address)

    else:
        print("No IPv4 addresses found.")

    print("\nIPv6 addresses:")

    if results["ipv6"]:

        for address in results["ipv6"]:
            print(" -", address)

    else:
        print("No IPv6 addresses found.")

    if results["errors"]:

        print("\nErrors:")

        for error in results["errors"]:
            print(" -", error)

    # Save reconnaissance evidence.

    evidence = {

        "target": url,

        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "results": results

    }

    filename = (
        "dns_"
        + hashlib.sha256(
            url.encode()
        ).hexdigest()[:12]
        + ".json"
    )

    evidence_path = os.path.join(
        EVIDENCE_DIR,
        filename
    )

    save_json(evidence_path, evidence)

    log_event(
        "DNS_RECON",
        "DNS reconnaissance completed for " + hostname
    )

    record_scan(
        url,
        "DNS reconnaissance completed",
        0
    )

    print("\n[SUCCESS] DNS evidence saved.")

    print("Evidence file:", filename)


# ==========================================
# BASIC DOMAIN INFORMATION
# ==========================================

def domain_information():

    print("\n========== DOMAIN INFORMATION ==========")

    list_targets()

    if not targets:
        return

    choice = input(
        "\nSelect authorized target number: "
    ).strip()

    if not choice.isdigit():
        print("[ERROR] Invalid selection.")
        return

    index = int(choice) - 1

    if index < 0 or index >= len(targets):
        print("[ERROR] Target not found.")
        return

    target = targets[index]

    if not target.get("authorized"):
        print("[BLOCKED] Target not authorized.")
        return

    url = normalize_target(target.get("url", ""))

    if not url:
        print("[ERROR] Invalid target.")
        return

    parsed = urllib.parse.urlsplit(url)

    print("\nProtocol:", parsed.scheme)

    print("Hostname:", parsed.hostname)

    print("Port:", parsed.port or (
        443 if parsed.scheme == "https" else 80
    ))

    print("Path:", parsed.path)

    print("Query parameters:", bool(parsed.query))

    print("Registered:", target.get("added", "Unknown"))

    log_event(
        "DOMAIN_INFO",
        "Domain information viewed for " + url
    )


# ==========================================
# 
# HTTP INSPECTION AND SECURITY HEADERS
# ==========================================

class NoRedirectHandler(urllib.request.HTTPRedirectHandler):

    def redirect_request(
        self,
        request,
        response,
        code,
        message,
        headers,
        new_url
    ):

        # Do not automatically follow redirects.
        return None


# ==========================================
# SAFE HTTP REQUEST
# ==========================================

def inspect_http_response(url):

    if not is_target_authorized(url):

        return {
            "success": False,
            "error": "Target is not authorized."
        }

    url = normalize_target(url)

    if not url:
        return {
            "success": False,
            "error": "Invalid target URL."
        }

    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": settings["user_agent"],
            "Accept": "text/html,application/json,*/*"
        },
        method="GET"
    )

    opener = urllib.request.build_opener(
        NoRedirectHandler()
    )

    result = {
        "success": False,
        "url": url,
        "status": None,
        "headers": {},
        "body_size": 0,
        "error": None
    }

    try:

        with opener.open(
            request,
            timeout=int(settings["timeout"])
        ) as response:

            result["success"] = True

            result["status"] = response.status

            result["headers"] = dict(
                response.headers.items()
            )

            body = response.read(
                int(settings["max_response_size"]) + 1
            )

            result["body_size"] = len(body)

            result["body_truncated"] = (
                len(body) > int(settings["max_response_size"])
            )

    except urllib.error.HTTPError as error:

        # HTTP error responses still contain useful
        # security configuration information.

        result["status"] = error.code

        result["headers"] = dict(
            error.headers.items()
        )

        result["success"] = True

        result["error"] = "HTTP response: " + str(error.code)

        try:

            body = error.read(
                int(settings["max_response_size"]) + 1
            )

            result["body_size"] = len(body)

            result["body_truncated"] = (
                len(body) > int(settings["max_response_size"])
            )

        except OSError:
            pass

        error.close()

    except (
        urllib.error.URLError,
        TimeoutError,
        OSError,
        ValueError
    ) as error:

        result["error"] = str(error)

    return result


# ==========================================
# SECURITY HEADER DEFINITIONS
# ==========================================

SECURITY_HEADERS = {

    "strict-transport-security": {
        "severity": "HIGH",
        "description": "HTTP Strict Transport Security is missing.",
        "recommendation": "Configure HSTS for HTTPS websites."
    },

    "content-security-policy": {
        "severity": "MEDIUM",
        "description": "Content Security Policy is missing.",
        "recommendation": "Configure a restrictive Content-Security-Policy."
    },

    "x-content-type-options": {
        "severity": "LOW",
        "description": "X-Content-Type-Options is missing.",
        "recommendation": "Set X-Content-Type-Options: nosniff."
    },

    "x-frame-options": {
        "severity": "MEDIUM",
        "description": "Clickjacking protection header is missing.",
        "recommendation": "Use X-Frame-Options or CSP frame-ancestors."
    },

    "referrer-policy": {
        "severity": "LOW",
        "description": "Referrer-Policy is missing.",
        "recommendation": "Configure a suitable Referrer-Policy."
    },

    "permissions-policy": {
        "severity": "LOW",
        "description": "Permissions-Policy is missing.",
        "recommendation": "Restrict browser features not required by the application."
    }

}


# ==========================================
# SECURITY HEADER ANALYSIS
# ==========================================

def analyze_security_headers(url, headers):

    normalized_headers = {
        key.lower(): value
        for key, value in headers.items()
    }

    results = []

    print("\n========== SECURITY HEADER ANALYSIS ==========")

    for header, details in SECURITY_HEADERS.items():

        value = normalized_headers.get(header)

        if value:

            status = "PRESENT"

            print("[+]", header, "-", status)

        else:

            status = "MISSING"

            print("[-]", header, "-", status)

            finding = save_finding(
                url,
                "HTTP SECURITY HEADERS",
                "Missing " + header,
                details["severity"],
                details["description"],
                details["recommendation"]
            )

            results.append(finding)

    return results


# ==========================================
# WEBSITE HTTP INSPECTION
# ==========================================

def http_inspection():

    print("\n========== HTTP INSPECTION ==========")

    list_targets()

    if not targets:
        return

    choice = input(
        "\nSelect authorized target number: "
    ).strip()

    if not choice.isdigit():
        print("[ERROR] Invalid selection.")
        return

    index = int(choice) - 1

    if index < 0 or index >= len(targets):
        print("[ERROR] Target not found.")
        return

    url = targets[index].get("url", "")

    if not is_target_authorized(url):

        print("[BLOCKED] Target is not authorized.")
        return

    print("\nConnecting to:", url)

    result = inspect_http_response(url)

    if not result["success"]:

        print("\n[ERROR]", result["error"])

        log_event(
            "HTTP_ERROR",
            str(result["error"])
        )

        record_scan(url, "HTTP inspection failed", 0)

        return

    print("\n========== HTTP RESULTS ==========")

    print("Status code:", result["status"])

    print("Response size:", result["body_size"], "bytes")

    print(
        "Server:",
        result["headers"].get("Server", "Not disclosed")
    )

    print(
        "Content-Type:",
        result["headers"].get("Content-Type", "Unknown")
    )

    print("\nAnalyzing security headers...")

    new_findings = analyze_security_headers(
        url,
        result["headers"]
    )

    evidence = {

        "target": url,

        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "status": result["status"],

        "headers": result["headers"],

        "body_size": result["body_size"],

        "findings": new_findings

    }

    filename = (
        "http_"
        + hashlib.sha256(
            url.encode()
        ).hexdigest()[:12]
        + ".json"
    )

    save_json(
        os.path.join(EVIDENCE_DIR, filename),
        evidence
    )

    record_scan(
        url,
        "HTTP inspection completed",
        len(new_findings)
    )

    log_event(
        "HTTP_INSPECTION",
        "Completed inspection for " + url
    )

    print("\nFindings:", len(new_findings))

    print("[SUCCESS] HTTP inspection completed.")



# ==========================================
# 
# HTTPS CERTIFICATE AND TLS INSPECTOR
# ==========================================

def inspect_tls_certificate(url):

    if not is_target_authorized(url):

        return {
            "success": False,
            "error": "Target is not authorized."
        }

    normalized = normalize_target(url)

    if not normalized:

        return {
            "success": False,
            "error": "Invalid target URL."
        }

    parsed = urllib.parse.urlsplit(normalized)

    hostname = parsed.hostname

    port = parsed.port or 443

    result = {

        "success": False,

        "hostname": hostname,

        "port": port,

        "certificate": {},

        "error": None

    }

    if parsed.scheme != "https":

        result["error"] = "Target does not use HTTPS."

        return result

    try:

        context = ssl.create_default_context()

        with socket.create_connection(
            (hostname, port),
            timeout=int(settings["timeout"])
        ) as connection:

            with context.wrap_socket(
                connection,
                server_hostname=hostname
            ) as secure_socket:

                certificate = secure_socket.getpeercert()

                result["success"] = True

                result["certificate"] = certificate

                result["tls_version"] = (
                    secure_socket.version()
                )

                result["cipher"] = (
                    secure_socket.cipher()
                )

    except ssl.SSLCertVerificationError as error:

        result["error"] = (
            "Certificate verification failed: " + str(error)
        )

    except (
        ssl.SSLError,
        socket.timeout,
        socket.gaierror,
        OSError,
        ValueError
    ) as error:

        result["error"] = str(error)

    return result


# ==========================================
# CERTIFICATE INFORMATION
# ==========================================

def extract_certificate_name(entries):

    names = []

    for group in entries:

        for item in group:

            if isinstance(item, tuple) and len(item) == 2:

                key, value = item

                if key == "commonName":
                    names.append(value)

    return ", ".join(names) if names else "Unknown"


# ==========================================
# CERTIFICATE ANALYSIS
# ==========================================

def analyze_certificate(url, result):

    print("\n========== TLS CERTIFICATE ANALYSIS ==========")

    if not result["success"]:

        print("[ERROR]", result["error"])

        if "verification failed" in str(
            result["error"]
        ).lower():

            save_finding(
                url,
                "TLS SECURITY",
                "TLS certificate verification failed",
                "HIGH",
                str(result["error"]),
                "Install a valid certificate matching the website hostname."
            )

        return

    certificate = result["certificate"]

    subject = extract_certificate_name(
        certificate.get("subject", ())
    )

    issuer = extract_certificate_name(
        certificate.get("issuer", ())
    )

    expiration = certificate.get(
        "notAfter",
        "Unknown"
    )

    print("Hostname:", result["hostname"])

    print("Port:", result["port"])

    print("TLS Version:", result.get("tls_version"))

    print("Cipher:", result.get("cipher"))

    print("Certificate Subject:", subject)

    print("Certificate Issuer:", issuer)

    print("Expiration:", expiration)

    # Check certificate expiration.

    if expiration != "Unknown":

        try:

            expiration_date = datetime.strptime(
                expiration,
                "%b %d %H:%M:%S %Y %Z"
            ).replace(tzinfo=timezone.utc)

            current_date = datetime.now(timezone.utc)

            remaining = (
                expiration_date - current_date
            ).days

            print("Days until expiration:", remaining)

            if remaining < 0:

                save_finding(
                    url,
                    "TLS SECURITY",
                    "Expired TLS certificate",
                    "HIGH",
                    "The certificate expiration date has passed.",
                    "Renew and install a valid TLS certificate."
                )

            elif remaining <= 30:

                save_finding(
                    url,
                    "TLS SECURITY",
                    "TLS certificate expires soon",
                    "MEDIUM",
                    "The certificate expires within 30 days.",
                    "Renew the certificate before expiration."
                )

        except ValueError:

            print("[WARNING] Could not parse expiration date.")

    # Check TLS version.

    tls_version = result.get("tls_version", "")

    if tls_version in ("TLSv1", "TLSv1.1", "SSLv3"):

        save_finding(
            url,
            "TLS SECURITY",
            "Outdated TLS protocol",
            "HIGH",
            "The server negotiated an outdated TLS protocol.",
            "Configure TLS 1.2 or TLS 1.3."
        )

    print("\n[SUCCESS] Certificate analysis completed.")


# ==========================================
# TLS INSPECTION MENU FUNCTION
# ==========================================

def tls_inspection():

    print("\n========== HTTPS / TLS INSPECTOR ==========")

    list_targets()

    if not targets:
        return

    choice = input(
        "\nSelect authorized target number: "
    ).strip()

    if not choice.isdigit():

        print("[ERROR] Invalid selection.")
        return

    index = int(choice) - 1

    if index < 0 or index >= len(targets):

        print("[ERROR] Target not found.")
        return

    url = targets[index].get("url", "")

    if not is_target_authorized(url):

        print("[BLOCKED] Target not authorized.")
        return

    print("\nInspecting HTTPS certificate...")

    result = inspect_tls_certificate(url)

    analyze_certificate(url, result)

    evidence = {

        "target": url,

        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "results": result

    }

    filename = (
        "tls_"
        + hashlib.sha256(
            url.encode()
        ).hexdigest()[:12]
        + ".json"
    )

    save_json(
        os.path.join(EVIDENCE_DIR, filename),
        evidence
    )

    log_event(
        "TLS_INSPECTION",
        "TLS inspection completed for " + url
    )

    print("\nTLS evidence saved:", filename)



# ==========================================
# 
# COOKIE ANALYZER AND PORT INSPECTOR
# ==========================================

# ==========================================
# COOKIE SECURITY ANALYZER
# ==========================================

def analyze_cookies(url, headers):

    print("\n========== COOKIE SECURITY ANALYSIS ==========")

    set_cookie = None

    for name, value in headers.items():

        if name.lower() == "set-cookie":
            set_cookie = value
            break

    if not set_cookie:

        print("No Set-Cookie header detected.")

        return []

    cookies = SimpleCookie()

    try:

        cookies.load(set_cookie)

    except Exception as error:

        print("[WARNING] Cookie parsing error:", error)

        return []

    results = []

    if not cookies:

        print("No readable cookies found.")

        return results

    for cookie_name, cookie in cookies.items():

        print("\nCookie:", cookie_name)

        secure = bool(cookie["secure"])

        httponly = bool(cookie["httponly"])

        samesite = cookie["samesite"]

        print("Secure:", secure)

        print("HttpOnly:", httponly)

        print("SameSite:", samesite or "Not specified")

        if url.startswith("https://") and not secure:

            results.append(
                save_finding(
                    url,
                    "COOKIE SECURITY",
                    "Cookie missing Secure flag: " + cookie_name,
                    "MEDIUM",
                    "A cookie was set without the Secure attribute.",
                    "Set the Secure attribute so the cookie is only sent over HTTPS."
                )
            )

        if not httponly:

            results.append(
                save_finding(
                    url,
                    "COOKIE SECURITY",
                    "Cookie missing HttpOnly flag: " + cookie_name,
                    "LOW",
                    "A cookie was set without the HttpOnly attribute.",
                    "Use HttpOnly for session cookies that do not need JavaScript access."
                )
            )

        if not samesite:

            results.append(
                save_finding(
                    url,
                    "COOKIE SECURITY",
                    "Cookie missing SameSite attribute: " + cookie_name,
                    "LOW",
                    "A cookie was set without an explicit SameSite attribute.",
                    "Configure an appropriate SameSite policy."
                )
            )

    print("\nCookie analysis complete.")

    return results


# ==========================================
# COOKIE INSPECTION
# ==========================================

def cookie_inspection():

    print("\n========== COOKIE INSPECTOR ==========")

    list_targets()

    if not targets:
        return

    choice = input(
        "\nSelect authorized target number: "
    ).strip()

    if not choice.isdigit():

        print("[ERROR] Invalid selection.")
        return

    index = int(choice) - 1

    if index < 0 or index >= len(targets):

        print("[ERROR] Target not found.")
        return

    url = targets[index].get("url", "")

    if not is_target_authorized(url):

        print("[BLOCKED] Target not authorized.")
        return

    result = inspect_http_response(url)

    if not result["success"]:

        print("[ERROR]", result["error"])
        return

    cookie_findings = analyze_cookies(
        url,
        result["headers"]
    )

    evidence = {

        "target": url,

        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "findings": cookie_findings

    }

    filename = (
        "cookies_"
        + hashlib.sha256(
            url.encode()
        ).hexdigest()[:12]
        + ".json"
    )

    save_json(
        os.path.join(EVIDENCE_DIR, filename),
        evidence
    )

    log_event(
        "COOKIE_INSPECTION",
        "Cookie inspection completed for " + url
    )

    print("\nFindings:", len(cookie_findings))

    print("Evidence saved:", filename)


# ==========================================
# APPROVED-PORT INSPECTOR
# ==========================================

def inspect_port(hostname, port):

    result = {

        "host": hostname,

        "port": port,

        "status": "UNKNOWN",

        "error": None

    }

    try:

        with socket.create_connection(
            (hostname, port),
            timeout=2
        ):

            result["status"] = "OPEN"

    except socket.timeout:

        result["status"] = "FILTERED"

    except ConnectionRefusedError:

        result["status"] = "CLOSED"

    except OSError as error:

        result["status"] = "UNAVAILABLE"

        result["error"] = str(error)

    return result


# ==========================================
# PORT INSPECTION MENU
# ==========================================

def port_inspection():

    print("\n========== APPROVED-PORT INSPECTOR ==========")

    list_targets()

    if not targets:
        return

    choice = input(
        "\nSelect authorized target number: "
    ).strip()

    if not choice.isdigit():

        print("[ERROR] Invalid selection.")
        return

    index = int(choice) - 1

    if index < 0 or index >= len(targets):

        print("[ERROR] Target not found.")
        return

    url = targets[index].get("url", "")

    if not is_target_authorized(url):

        print("[BLOCKED] Target not authorized.")
        return

    parsed = urllib.parse.urlsplit(url)

    hostname = parsed.hostname

    print("\nTarget:", hostname)

    print("Checking predefined TCP ports...")

    results = []

    for port in APPROVED_PORTS:

        result = inspect_port(hostname, port)

        results.append(result)

        print(
            "Port",
            port,
            ":",
            result["status"]
        )

        # Small delay between connection attempts.
        time.sleep(0.2)

    evidence = {

        "target": url,

        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "results": results

    }

    filename = (
        "ports_"
        + hashlib.sha256(
            url.encode()
        ).hexdigest()[:12]
        + ".json"
    )

    save_json(
        os.path.join(EVIDENCE_DIR, filename),
        evidence
    )

    open_count = sum(
        1 for item in results
        if item["status"] == "OPEN"
    )

    log_event(
        "PORT_INSPECTION",
        "Port inspection completed for " + hostname
    )

    record_scan(
        url,
        "Port inspection completed",
        0
    )

    print("\nOpen ports found:", open_count)

    print("Evidence saved:", filename)




# ==========================================
# 
# MISCONFIGURATION AND RISK ANALYSIS
# ==========================================

# ==========================================
# AUTHORIZED TARGET SELECTION
# ==========================================

def select_authorized_target():

    list_targets()

    if not targets:
        return None

    choice = input(
        "\nSelect authorized target number: "
    ).strip()

    if not choice.isdigit():
        print("[ERROR] Invalid selection.")
        return None

    index = int(choice) - 1

    if index < 0 or index >= len(targets):
        print("[ERROR] Target not found.")
        return None

    url = targets[index].get("url", "")

    if not is_target_authorized(url):
        print("[BLOCKED] Target not authorized.")
        return None

    return url


# ==========================================
# SAFE MISCONFIGURATION CHECKS
# ==========================================

def safe_misconfiguration_check(url):

    print("\n========== MISCONFIGURATION CHECK ==========")

    if not is_target_authorized(url):

        print("[BLOCKED] Target not authorized.")
        return []

    result = inspect_http_response(url)

    if not result["success"]:

        print("[ERROR]", result["error"])
        return []

    headers = {
        key.lower(): value
        for key, value in result["headers"].items()
    }

    new_findings = []

    parsed = urllib.parse.urlsplit(url)

    # Check 1: Insecure HTTP transport.

    if parsed.scheme == "http":

        print("[-] Website uses unencrypted HTTP.")

        new_findings.append(
            save_finding(
                url,
                "TRANSPORT SECURITY",
                "Website does not use HTTPS",
                "HIGH",
                "The registered website uses unencrypted HTTP.",
                "Configure HTTPS and redirect HTTP traffic to HTTPS."
            )
        )

    else:

        print("[+] Website uses HTTPS.")

    # Check 2: Server version disclosure.

    server_header = headers.get("server", "")

    if server_header:

        print("\nServer header:", server_header)

        if re.search(
            r"\d+\.\d+",
            server_header
        ):

            print("[-] Possible server version disclosure.")

            new_findings.append(
                save_finding(
                    url,
                    "INFORMATION DISCLOSURE",
                    "Server version disclosed",
                    "LOW",
                    "The HTTP Server header appears to expose a version number.",
                    "Consider reducing unnecessary server version information."
                )
            )

        else:

            print("[+] No obvious server version number.")

    else:

        print("\n[+] Server header not disclosed.")

    # Check 3: Technology disclosure.

    powered_by = headers.get("x-powered-by")

    if powered_by:

        print("\n[-] Technology disclosure:", powered_by)

        new_findings.append(
            save_finding(
                url,
                "INFORMATION DISCLOSURE",
                "Technology information disclosed",
                "LOW",
                "The X-Powered-By header exposes technology information.",
                "Remove unnecessary X-Powered-By response headers."
            )
        )

    else:

        print("\n[+] No X-Powered-By header detected.")

    # Check 4: HTTPS transport policy.

    if parsed.scheme == "https":

        hsts = headers.get(
            "strict-transport-security"
        )

        if hsts:

            print("\n[+] HSTS policy detected.")

        else:

            print("\n[-] HTTPS website has no HSTS header.")

            new_findings.append(
                save_finding(
                    url,
                    "TRANSPORT SECURITY",
                    "HSTS policy not configured",
                    "MEDIUM",
                    "The HTTPS response does not include Strict-Transport-Security.",
                    "Configure an appropriate HSTS policy."
                )
            )

    # Save evidence.

    evidence = {

        "target": url,

        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "checks_performed": 4,

        "findings": new_findings

    }

    filename = (
        "misconfiguration_"
        + hashlib.sha256(
            url.encode()
        ).hexdigest()[:12]
        + ".json"
    )

    save_json(
        os.path.join(EVIDENCE_DIR, filename),
        evidence
    )

    log_event(
        "MISCONFIGURATION_CHECK",
        "Completed checks for " + url
    )

    print("\nNew findings:", len(new_findings))

    return new_findings


# ==========================================
# RISK SCORING
# ==========================================

def calculate_risk_score(target):

    target_findings = [

        finding for finding in findings

        if isinstance(finding, dict)
        and finding.get("target") == target

    ]

    weights = {

        "CRITICAL": 10,
        "HIGH": 7,
        "MEDIUM": 4,
        "LOW": 1,
        "INFO": 0

    }

    score = sum(

        weights.get(
            finding.get("severity", "INFO"),
            0
        )

        for finding in target_findings

    )

    score = min(score, 100)

    if score >= 30:

        rating = "CRITICAL"

    elif score >= 20:

        rating = "HIGH"

    elif score >= 10:

        rating = "MEDIUM"

    elif score > 0:

        rating = "LOW"

    else:

        rating = "NO FINDINGS"

    return {

        "score": score,

        "rating": rating,

        "finding_count": len(target_findings)

    }


# ==========================================
# FINDINGS DASHBOARD
# ==========================================

def findings_dashboard():

    print("\n==========================================")
    print("          WEBSTRIKE FINDINGS")
    print("==========================================")

    if not findings:

        print("\nNo security findings recorded.")

        return

    severity_counts = Counter(

        finding.get("severity", "INFO")

        for finding in findings

        if isinstance(finding, dict)

    )

    print("\nTOTAL FINDINGS:", len(findings))

    print("\nSEVERITY SUMMARY")

    for severity in (
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW",
        "INFO"
    ):

        print(
            severity + ":",
            severity_counts.get(severity, 0)
        )

    print("\n========== FINDING DETAILS ==========")

    for index, finding in enumerate(findings, start=1):

        if not isinstance(finding, dict):
            continue

        print("\nFinding:", index)

        print("ID:", finding.get("id"))

        print("Target:", finding.get("target"))

        print("Category:", finding.get("category"))

        print("Title:", finding.get("title"))

        print("Severity:", finding.get("severity"))

        print("Description:", finding.get("description"))

        print(
            "Recommendation:",
            finding.get("recommendation")
        )

        print("--------------------------------------")


# ==========================================
# TARGET RISK REPORT
# ==========================================

def target_risk_report():

    print("\n========== TARGET RISK REPORT ==========")

    url = select_authorized_target()

    if not url:
        return

    risk = calculate_risk_score(url)

    print("\nTarget:", url)

    print("Risk Score:", risk["score"], "/ 100")

    print("Risk Rating:", risk["rating"])

    print("Total Findings:", risk["finding_count"])

    print("\nRisk score is a prioritization indicator,")
    print("not a certified vulnerability measurement.")

    log_event(
        "RISK_REPORT",
        "Risk report generated for " + url
    )


# ==========================================
# MISCONFIGURATION MENU
# ==========================================

def misconfiguration_inspection():

    print("\n========== SAFE MISCONFIGURATION CHECK ==========")

    url = select_authorized_target()

    if not url:
        return

    safe_misconfiguration_check(url)



# ==========================================
# 
# REPORTING AND EVIDENCE MANAGEMENT
# ==========================================

# ==========================================
# OPTIONAL PDF SUPPORT
# ==========================================

try:

    from reportlab.lib.pagesizes import letter
    from reportlab.pdfgen import canvas

    PDF_AVAILABLE = True

except ImportError:

    PDF_AVAILABLE = False


# ==========================================
# GENERATE JSON REPORT
# ==========================================

def generate_json_report():

    print("\n========== JSON REPORT GENERATOR ==========")

    url = select_authorized_target()

    if not url:
        return

    target_findings = [

        item for item in findings

        if isinstance(item, dict)
        and item.get("target") == url

    ]

    risk = calculate_risk_score(url)

    report = {

        "application": APP_NAME,

        "version": VERSION,

        "developer": DEVELOPER,

        "report_type": "Web Security Assessment",

        "generated": datetime.now(
            timezone.utc
        ).isoformat(),

        "target": url,

        "risk_assessment": risk,

        "finding_count": len(target_findings),

        "findings": target_findings

    }

    filename = (
        "webstrike_report_"
        + datetime.now().strftime("%Y%m%d_%H%M%S")
        + ".json"
    )

    path = os.path.join(
        REPORT_DIR,
        filename
    )

    if save_json(path, report):

        print("\n[SUCCESS] JSON report generated.")

        print("Location:", path)

        log_event(
            "REPORT_GENERATED",
            filename
        )


# ==========================================
# GENERATE PDF REPORT
# ==========================================

def generate_pdf_report():

    print("\n========== PDF REPORT GENERATOR ==========")

    if not PDF_AVAILABLE:

        print("\n[ERROR] ReportLab is not installed.")

        print("Install it in Pydroid using:")
        print("pip install reportlab")

        return

    url = select_authorized_target()

    if not url:
        return

    target_findings = [

        item for item in findings

        if isinstance(item, dict)
        and item.get("target") == url

    ]

    risk = calculate_risk_score(url)

    filename = (
        "webstrike_report_"
        + datetime.now().strftime("%Y%m%d_%H%M%S")
        + ".pdf"
    )

    path = os.path.join(
        REPORT_DIR,
        filename
    )

    try:

        pdf = canvas.Canvas(
            path,
            pagesize=letter
        )

        width, height = letter

        y = height - 50

        def write_line(text, size=10):

            nonlocal y

            if y < 60:

                pdf.showPage()

                y = height - 50

            pdf.setFont("Helvetica", size)

            pdf.drawString(
                50,
                y,
                str(text)[:110]
            )

            y -= size + 8

        write_line("WEBSTRIKE SECURITY ASSESSMENT", 16)

        write_line("Version: " + VERSION)

        write_line("Developer: " + DEVELOPER)

        write_line("Generated: " + datetime.now(
            timezone.utc
        ).isoformat())

        write_line(" ")

        write_line("TARGET INFORMATION", 13)

        write_line("Target: " + url)

        write_line("Risk Score: " + str(risk["score"]) + "/100")

        write_line("Risk Rating: " + risk["rating"])

        write_line("Total Findings: " + str(
            risk["finding_count"]
        ))

        write_line(" ")

        write_line("SECURITY FINDINGS", 13)

        if not target_findings:

            write_line("No findings recorded.")

        for index, finding in enumerate(
            target_findings,
            start=1
        ):

            write_line(
                str(index) + ". " + finding.get("title", ""),
                11
            )

            write_line(
                "Severity: " + finding.get("severity", "")
            )

            write_line(
                "Category: " + finding.get("category", "")
            )

            write_line(
                "Description: " + finding.get("description", "")
            )

            write_line(
                "Recommendation: " + finding.get("recommendation", "")
            )

            write_line(" ")

        write_line("ASSESSMENT LIMITATIONS", 13)

        write_line(
            "This report contains results from automated, non-destructive checks."
        )

        write_line(
            "Findings require manual verification."
        )

        write_line(
            "This report is not a guarantee that the target is secure."
        )

        pdf.save()

        print("\n[SUCCESS] PDF report generated.")

        print("Location:", path)

        log_event(
            "PDF_REPORT_GENERATED",
            filename
        )

    except Exception as error:

        print("[ERROR] PDF generation failed:", error)


# ==========================================
# SCAN HISTORY VIEWER
# ==========================================

def show_scan_history():

    print("\n========== SCAN HISTORY ==========")

    if not scan_history:

        print("No scan history available.")

        return

    for index, record in enumerate(
        scan_history[-50:],
        start=1
    ):

        print("\nRecord:", index)

        print("Target:", record.get("target"))

        print("Date:", record.get("timestamp"))

        print("Status:", record.get("status"))

        print(
            "Findings:",
            record.get("finding_count", 0)
        )

        print("------------------------------")


# ==========================================
# EVIDENCE MANAGER
# ==========================================

def evidence_manager():

    print("\n========== EVIDENCE MANAGER ==========")

    try:

        files = os.listdir(EVIDENCE_DIR)

    except OSError as error:

        print("[ERROR]", error)

        return

    json_files = [

        name for name in files

        if name.endswith(".json")

    ]

    if not json_files:

        print("No evidence files found.")

        return

    print("\nSaved evidence files:")

    for index, filename in enumerate(
        json_files,
        start=1
    ):

        print(str(index) + ".", filename)

    print("\nTotal evidence files:", len(json_files))


# ==========================================
# REPORT MENU
# ==========================================

def reporting_menu():

    while True:

        print("\n================================")
        print("       WEBSTRIKE REPORTS")
        print("================================")

        print("1. Generate JSON report")
        print("2. Generate PDF report")
        print("3. View scan history")
        print("4. View evidence files")
        print("0. Return to main menu")

        choice = input("\nSelect option: ").strip()

        if choice == "1":

            generate_json_report()

        elif choice == "2":

            generate_pdf_report()

        elif choice == "3":

            show_scan_history()

        elif choice == "4":

            evidence_manager()

        elif choice == "0":

            break

        else:

            print("[ERROR] Invalid selection.")



# ==========================================
# 
# MAIN DASHBOARD AND APPLICATION ENGINE
# ==========================================

# ==========================================
# APPLICATION BANNER
# ==========================================

def show_banner():

    print("\n")
    print("=" * 48)
    print("              WEBSTRIKE")
    print("       WEB SECURITY ASSESSMENT TOOL")
    print("=" * 48)

    print("Version:", VERSION)
    print("Developer:", DEVELOPER)

    print("=" * 48)


# ==========================================
# APPLICATION DASHBOARD
# ==========================================

def show_dashboard():

    print("\n========== SECURITY DASHBOARD ==========")

    print("Registered Targets:", len(targets))

    print("Total Findings:", len(findings))

    print("Recorded Scans:", len(scan_history))

    severity_counts = Counter(

        item.get("severity", "INFO")

        for item in findings

        if isinstance(item, dict)

    )

    print("\nFINDING SUMMARY")

    print("Critical:", severity_counts.get("CRITICAL", 0))

    print("High:", severity_counts.get("HIGH", 0))

    print("Medium:", severity_counts.get("MEDIUM", 0))

    print("Low:", severity_counts.get("LOW", 0))

    print("Informational:", severity_counts.get("INFO", 0))

    print("\nRECENT SCANS")

    for record in scan_history[-5:]:

        print(
            record.get("target"),
            "-",
            record.get("status")
        )


# ==========================================
# SETTINGS MANAGER
# ==========================================

def settings_menu():

    while True:

        print("\n========== WEBSTRIKE SETTINGS ==========")

        print("1. View settings")
        print("2. Change request timeout")
        print("3. Change maximum response size")
        print("4. Reset settings")
        print("0. Return")

        choice = input("\nSelect option: ").strip()

        if choice == "1":

            print("\nCurrent Settings:")

            for key, value in settings.items():

                print(key, ":", value)

        elif choice == "2":

            value = input(
                "Enter timeout in seconds (2-20): "
            ).strip()

            if value.isdigit() and 2 <= int(value) <= 20:

                settings["timeout"] = int(value)

                save_application_data()

                print("[SUCCESS] Timeout updated.")

            else:

                print("[ERROR] Enter a value from 2 to 20.")

        elif choice == "3":

            value = input(
                "Enter maximum response size in bytes (10000-5000000): "
            ).strip()

            if value.isdigit() and 10000 <= int(value) <= 5000000:

                settings["max_response_size"] = int(value)

                save_application_data()

                print("[SUCCESS] Response size updated.")

            else:

                print("[ERROR] Invalid response size.")

        elif choice == "4":

            settings.clear()

            settings.update({

                "timeout": MAX_REQUEST_TIMEOUT,

                "max_response_size": MAX_RESPONSE_SIZE,

                "user_agent": "WebStrike-Security-Scanner/1.0",

                "authorized_testing_only": True

            })

            save_application_data()

            print("[SUCCESS] Settings reset.")

        elif choice == "0":

            break

        else:

            print("[ERROR] Invalid selection.")


# ==========================================
# AUTOMATED SELF-TESTS
# ==========================================

def run_self_tests():

    print("\n========== WEBSTRIKE SELF-TESTS ==========")

    tests_passed = 0

    tests_failed = 0

    def run_test(name, test_function):

        nonlocal tests_passed
        nonlocal tests_failed

        try:

            result = test_function()

            if result:

                print("[PASS]", name)

                tests_passed += 1

            else:

                print("[FAIL]", name)

                tests_failed += 1

        except Exception as error:

            print("[FAIL]", name, "-", error)

            tests_failed += 1

    # Test 1: Valid HTTPS URL.

    run_test(
        "Valid HTTPS URL",
        lambda: normalize_target(
            "https://example.com"
        ) == "https://example.com/"
    )

    # Test 2: Automatic HTTPS normalization.

    run_test(
        "Automatic HTTPS normalization",
        lambda: normalize_target(
            "example.com"
        ) == "https://example.com/"
    )

    # Test 3: Invalid URL rejection.

    run_test(
        "Invalid URL rejection",
        lambda: normalize_target(
            "not a valid website"
        ) is None
    )

    # Test 4: Unsupported protocol rejection.

    run_test(
        "Unsupported protocol rejection",
        lambda: normalize_target(
            "ftp://example.com"
        ) is None
    )

    # Test 5: URL credentials rejection.

    run_test(
        "Embedded credentials rejection",
        lambda: normalize_target(
            "https://user:password@example.com"
        ) is None
    )

    # Test 6: Valid IPv4 parsing.

    run_test(
        "IPv4 address validation",
        lambda: ipaddress.ip_address(
            "192.168.1.1"
        ).version == 4
    )

    # Test 7: Valid IPv6 parsing.

    run_test(
        "IPv6 address validation",
        lambda: ipaddress.ip_address(
            "2001:db8::1"
        ).version == 6
    )

    # Test 8: Risk score calculation.

    def test_risk_score():

        temporary_finding = {

            "target": "https://test.example",

            "severity": "HIGH"

        }

        original_length = len(findings)

        findings.append(temporary_finding)

        try:

            result = calculate_risk_score(
                "https://test.example"
            )

            return (
                result["score"] == 7
                and result["rating"] == "LOW"
            )

        finally:

            del findings[original_length:]

    run_test(
        "Risk score calculation",
        test_risk_score
    )

    # Test 9: Target authorization.

    def test_authorization():

        original_length = len(targets)

        targets.append({

            "url": "https://test.example/",

            "authorized": True

        })

        try:

            return is_target_authorized(
                "https://test.example"
            )

        finally:

            del targets[original_length:]

    run_test(
        "Authorized target validation",
        test_authorization
    )

    # Test 10: Unauthorized target rejection.

    run_test(
        "Unauthorized target rejection",
        lambda: not is_target_authorized(
            "https://unauthorized.example"
        )
    )

    # Test 11: JSON storage.

    def test_json_storage():

        temporary_path = os.path.join(
            DATA_DIR,
            "self_test.json"
        )

        test_data = {
            "test": "success",
            "number": 123
        }

        try:

            if not save_json(
                temporary_path,
                test_data
            ):
                return False

            loaded = load_json(
                temporary_path,
                {}
            )

            return loaded == test_data

        finally:

            if os.path.exists(temporary_path):

                os.remove(temporary_path)

    run_test(
        "JSON save and load",
        test_json_storage
    )

    # Test 12: Security header definitions.

    run_test(
        "Security header definitions",
        lambda: (
            "content-security-policy" in SECURITY_HEADERS
            and "strict-transport-security" in SECURITY_HEADERS
        )
    )

    print("\n========================================")

    print("TESTS PASSED:", tests_passed)

    print("TESTS FAILED:", tests_failed)

    print("TOTAL TESTS:", tests_passed + tests_failed)

    if tests_failed == 0:

        print("\n[SUCCESS] ALL SELF-TESTS PASSED.")

    else:

        print("\n[WARNING] SOME TESTS FAILED.")

    print("========================================")

    log_event(
        "SELF_TEST",
        str(tests_passed) + " passed, "
        + str(tests_failed) + " failed"
    )


# ==========================================
# MAIN APPLICATION MENU
# ==========================================

def main_menu():

    while True:

        show_banner()

        print("\nMAIN MENU")

        print("--------------------------------")

        print("1. Security Dashboard")

        print("2. Add Authorized Target")

        print("3. List Registered Targets")

        print("4. Remove Target")

        print("5. DNS Reconnaissance")

        print("6. Domain Information")

        print("7. HTTP Security Inspection")

        print("8. TLS Certificate Inspector")

        print("9. Cookie Security Analyzer")

        print("10. Approved-Port Inspector")

        print("11. Misconfiguration Checks")

        print("12. Findings Dashboard")

        print("13. Target Risk Report")

        print("14. Reporting and Evidence")

        print("15. Application Settings")

        print("16. Automated Self-Tests")

        print("0. Exit WebStrike")

        print("--------------------------------")

        choice = input("\nSelect option: ").strip()

        if choice == "1":

            show_dashboard()

        elif choice == "2":

            add_target()

        elif choice == "3":

            list_targets()

        elif choice == "4":

            remove_target()

        elif choice == "5":

            dns_reconnaissance()

        elif choice == "6":

            domain_information()

        elif choice == "7":

            http_inspection()

        elif choice == "8":

            tls_inspection()

        elif choice == "9":

            cookie_inspection()

        elif choice == "10":

            port_inspection()

        elif choice == "11":

            misconfiguration_inspection()

        elif choice == "12":

            findings_dashboard()

        elif choice == "13":

            target_risk_report()

        elif choice == "14":

            reporting_menu()

        elif choice == "15":

            settings_menu()

        elif choice == "16":

            run_self_tests()

        elif choice == "0":

            print("\nSaving WebStrike data...")

            save_application_data()

            log_event(
                "APPLICATION_EXIT",
                "WebStrike closed normally."
            )

            print("\nWebStrike closed successfully.")

            break

        else:

            print("\n[ERROR] Invalid menu selection.")

        input("\nPress ENTER to return to the menu...")


# ==========================================
# APPLICATION STARTUP
# ==========================================

def main():

    print("\nStarting WebStrike...")

    load_application_data()

    log_event(
        "APPLICATION_START",
        "WebStrike Version " + VERSION + " started."
    )

    print("\nApplication data loaded.")

    print("Registered targets:", len(targets))

    print("Existing findings:", len(findings))

    main_menu()


# ==========================================
# PROGRAM ENTRY POINT
# ==========================================

if __name__ == "__main__":

    try:

        main()

    except KeyboardInterrupt:

        print("\n\nWebStrike interrupted.")

        save_application_data()

    except Exception as error:

        print("\nAPPLICATION ERROR:", error)

        save_application_data()

        raise

