import re
from bs4 import BeautifulSoup


def finding(
    url,
    issue,
    severity,
    evidence,
    category,
    confidence="Low"
):
    return {
        "url": url,
        "issue": issue,
        "severity": severity,
        "evidence": evidence,
        "category": category,
        "confidence": confidence
    }


def check_headers(url, response):
    results = []
    headers = response.headers

    required = {
        "Content-Security-Policy": "Medium",
        "X-Content-Type-Options": "Low",
        "Referrer-Policy": "Low",
        "X-Frame-Options": "Low"
    }

    if url.startswith("https://"):
        required["Strict-Transport-Security"] = "Medium"

    for header, severity in required.items():
        if not headers.get(header):
            results.append(finding(
                url,
                f"Missing {header}",
                severity,
                f"{header} was not observed in response",
                "Security Headers",
                "High"
            ))

    return results


def check_cookies(url, response):
    results = []

    cookie_header = response.headers.get("Set-Cookie")

    if not cookie_header:
        return results

    parts = cookie_header.split(";")
    cookie_name = parts[0].split("=")[0].strip()

    attributes = {
        part.strip().split("=")[0].lower()
        for part in parts[1:]
        if part.strip()
    }

    if url.startswith("https://") and "secure" not in attributes:
        results.append(finding(
            url,
            "Cookie missing Secure",
            "Medium",
            cookie_name,
            "Cookie Security",
            "High"
        ))

    if "httponly" not in attributes:
        results.append(finding(
            url,
            "Cookie missing HttpOnly",
            "Low",
            cookie_name,
            "Cookie Security",
            "High"
        ))

    return results


def check_forms(url, response):
    results = []

    content_type = response.headers.get(
        "Content-Type", ""
    )

    if "text/html" not in content_type.lower():
        return results

    soup = BeautifulSoup(
        response.text, "html.parser"
    )

    for form in soup.find_all("form"):
        method = form.get(
            "method", "GET"
        ).upper()

        inputs = form.find_all(
            ["input", "textarea", "select"]
        )

        has_password = any(
            element.get("type", "").lower() == "password"
            for element in inputs
        )

        has_csrf_indicator = any(
            element.get("name", "").lower()
            in (
                "csrf",
                "csrf_token",
                "_csrf",
                "authenticity_token",
                "__requestverificationtoken"
            )
            for element in inputs
        )

        if has_password and url.startswith("http://"):
            results.append(finding(
                url,
                "Password form served over HTTP",
                "High",
                "Password input observed on HTTP page",
                "Transport Security",
                "High"
            ))

        if method == "GET" and has_password:
            results.append(finding(
                url,
                "Password form uses GET",
                "High",
                "Password input observed in a GET form",
                "Form Security",
                "High"
            ))

        if method == "POST" and not has_csrf_indicator:
            results.append(finding(
                url,
                "CSRF protection not evident",
                "Info",
                "No common CSRF token field detected. "
                "This does not prove missing CSRF protection.",
                "Form Security",
                "Low"
            ))

    return results


def check_directory_listing(url, response):
    findings = []

    content_type = response.headers.get("Content-Type", "")

    if "text/html" not in content_type.lower():
        return findings

    body = response.text[:500000].lower()

    if (
        "<title>index of /" in body
        or "<h1>index of /" in body
    ):
        findings.append({
            "url": url,
            "issue": "Potential Directory Listing",
            "severity": "Medium",
            "evidence": "Directory listing indicators detected.",
            "category": "Information Disclosure",
            "confidence": "Medium"
        })

    return findings

def check_server_disclosure(url, response):
    findings = []

    server = response.headers.get("Server", "")
    powered_by = response.headers.get("X-Powered-By", "")

    version_pattern = re.compile(
        r"\b(?:Apache|nginx|Microsoft-IIS|PHP|"
        r"Express|OpenSSL|Tomcat)[/\s-]*"
        r"\d+(?:\.\d+){0,3}",
        re.IGNORECASE
    )

    for header_name, value in (
        ("Server", server),
        ("X-Powered-By", powered_by)
    ):
        if value and version_pattern.search(value):
            findings.append(finding(
                url,
                "Server Version Disclosure",
                "Low",
                f"{header_name} header exposes: {value[:150]}",
                "Information Disclosure",
                "High"
            ))

    return findings

def check_cors(url, response):
    findings = []

    allowed_origin = response.headers.get(
        "Access-Control-Allow-Origin", ""
    ).strip()

    allow_credentials = response.headers.get(
        "Access-Control-Allow-Credentials", ""
    ).strip().lower()

    if allowed_origin == "*":
        findings.append(finding(
            url,
            "Permissive CORS Policy",
            "Low",
            "Access-Control-Allow-Origin is set to '*'. "
            "Review whether public cross-origin access is intended.",
            "CORS Security",
            "High"
        ))

    elif allowed_origin and allow_credentials == "true":
        findings.append(finding(
            url,
            "CORS Allows Credentials",
            "Medium",
            "A specific Access-Control-Allow-Origin value "
            "is combined with Access-Control-Allow-Credentials: true. "
            "Verify that the allowed origin is trusted.",
            "CORS Security",
            "Medium"
        ))

    return findings

def check_sensitive_cache(url, response):
    findings = []

    content_type = response.headers.get("Content-Type", "")

    if "text/html" not in content_type.lower():
        return findings

    body = response.text[:500000]
    soup = BeautifulSoup(body, "html.parser")

    has_password_form = any(
        element.get("type", "").lower() == "password"
        for element in soup.find_all("input")
    )

    sensitive_path = any(
        keyword in url.lower()
        for keyword in (
            "login", "signin", "account",
            "profile", "dashboard", "password"
        )
    )

    if not has_password_form and not sensitive_path:
        return findings

    cache_control = response.headers.get(
        "Cache-Control", ""
    ).lower()

    if "no-store" not in cache_control:
        severity = (
            "Medium"
            if "public" in cache_control or "max-age" in cache_control
            else "Low"
        )

        findings.append(finding(
            url,
            "Sensitive Page Missing No-Store Cache Directive",
            severity,
            (
                f"Cache-Control: {cache_control or 'Not present'}. "
                "Sensitive pages should generally use "
                "Cache-Control: no-store."
            ),
            "Security Configuration",
            "Medium"
        ))

    return findings
    
CHECKS = [
    check_headers,
    check_cookies,
    check_forms,
    check_directory_listing,
    check_server_disclosure,
    check_cors,
    check_sensitive_cache
]


def analyze(url, response):
    findings = []

    for check in CHECKS:
        try:
            results = check(url, response)

            if results:
                findings.extend(results)

        except Exception as exc:
            findings.append({
                "url": url,
                "issue": "Analyzer error",
                "severity": "Info",
                "evidence": str(exc),
                "category": "Scanner",
                "confidence": "Low"
            })

    return findings
