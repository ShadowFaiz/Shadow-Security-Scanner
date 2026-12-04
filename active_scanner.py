
import re
import uuid
from urllib.parse import (
    urlparse,
    parse_qsl,
    urlencode,
    urlunparse
)

MAX_PARAMETERS = 8

SQL_ERROR_PATTERNS = [
    r"You have an error in your SQL syntax",
    r"Warning:\s*mysql_",
    r"mysqli_sql_exception",
    r"PostgreSQL.*ERROR:",
    r"pg_query\(\).*error",
    r"SQLite3?::?Exception",
    r"sqlite3\.OperationalError",
    r"Microsoft SQL Server",
    r"ODBC SQL Server Driver",
    r"Unclosed quotation mark after the character string",
    r"ORA-\d{5}",
    r"SQLSTATE\[[A-Z0-9]+\]",
    r"syntax error at or near"
]

REDIRECT_PARAMETERS = {
    "url", "redirect", "redirect_url",
    "return", "return_url", "next",
    "continue", "destination", "target"
}


def make_finding(url, issue, severity, evidence,
                 category, confidence="Medium"):

    return {
        "url": url,
        "issue": issue,
        "severity": severity,
        "evidence": evidence,
        "category": category,
        "confidence": confidence
    }


def get_parameters(url):
    return parse_qsl(
        urlparse(url).query,
        keep_blank_values=True
    )[:MAX_PARAMETERS]


def build_test_url(url, parameters):
    parsed = urlparse(url)

    return urlunparse((
        parsed.scheme,
        parsed.netloc,
        parsed.path,
        parsed.params,
        urlencode(parameters),
        parsed.fragment
    ))



def check_sql_injection(url, safe_get):
    findings = []
    parameters = get_parameters(url)

    if not parameters:
        return findings

    # Capture the original response as a baseline.
    try:
        baseline_response = safe_get(url)

        if baseline_response is None:
            return findings

        baseline_body = baseline_response.text[:500000]

    except Exception:
        return findings

    # Record database errors already present in the baseline.
    baseline_errors = {
        pattern
        for pattern in SQL_ERROR_PATTERNS
        if re.search(pattern, baseline_body, re.IGNORECASE)
    }

    for index, (name, value) in enumerate(parameters):

        modified = list(parameters)

        # Use a limited quote-based test.
        modified[index] = (name, value + "'")

        test_url = build_test_url(url, modified)

        try:
            response = safe_get(test_url)

            if response is None:
                continue

            body = response.text[:500000]

            for pattern in SQL_ERROR_PATTERNS:

                if pattern in baseline_errors:
                    continue

                match = re.search(
                    pattern,
                    body,
                    re.IGNORECASE
                )

                if match:
                    findings.append(make_finding(
                        url,
                        "Potential SQL Injection",
                        "High",
                        (
                            f"Database error signature detected: "
                            f"{match.group(0)[:150]}. "
                            f"Parameter tested: {name}. "
                            "The signature was not observed "
                            "in the baseline response."
                        ),
                        "SQL Injection",
                        "Medium"
                    ))

                    break

        except Exception:
            continue

    return findings



def check_reflected_input(url, safe_get):
    findings = []
    parameters = get_parameters(url)

    for index, (name, value) in enumerate(parameters):
        marker = "SHADOW" + uuid.uuid4().hex[:12]

        modified = list(parameters)
        modified[index] = (name, marker)

        test_url = build_test_url(url, modified)

        try:
            response = safe_get(test_url)

            if response is None:
                continue

            body = response.text[:500000]

            if marker in body:
                findings.append(make_finding(
                    url,
                    "Reflected Input Detected",
                    "Info",
                    f"Unique marker reflected in response "
                    f"for parameter: {name}. "
                    "Reflection alone does not confirm XSS.",
                    "Cross-Site Scripting",
                    "Low"
                ))

        except Exception:
            continue

    return findings


def check_open_redirect(url, safe_get):
    findings = []
    parameters = get_parameters(url)

    for index, (name, value) in enumerate(parameters):
        if name.lower() not in REDIRECT_PARAMETERS:
            continue

        modified = list(parameters)
        modified[index] = (
            name,
            "https://example.invalid/"
        )

        test_url = build_test_url(url, modified)

        try:
            response = safe_get(test_url)

            if response is None:
                continue

            location = response.headers.get(
                "Location", ""
            )

            parsed_location = urlparse(location)

            if (
                response.status_code in (301, 302, 303, 307, 308)
                and parsed_location.hostname == "example.invalid"
            ):
                findings.append(make_finding(
                    url,
                    "Potential Open Redirect",
                    "Medium",
                    f"Parameter {name} redirected to "
                    "the controlled test destination.",
                    "Open Redirect",
                    "High"
                ))

        except Exception:
            continue

    return findings


def run_active_checks(url, safe_get):
    findings = []

    checks = [
        check_sql_injection,
        check_reflected_input,
        check_open_redirect
    ]

    for check in checks:
        try:
            findings.extend(check(url, safe_get))
        except Exception:
            continue

    return findings
