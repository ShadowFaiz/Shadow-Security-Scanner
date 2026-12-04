
REMEDIATION = {
    "Missing Content-Security-Policy":
        "Deploy a Content-Security-Policy appropriate "
        "to your application. Start with report-only mode "
        "and review violations before enforcing it.",

    "Missing Strict-Transport-Security":
        "Configure HSTS on HTTPS responses after ensuring "
        "HTTPS is correctly deployed across your domain.",

    "Missing X-Frame-Options":
        "Configure framing protection. Prefer the "
        "frame-ancestors directive in CSP.",

    "Missing X-Content-Type-Options":
        "Set X-Content-Type-Options: nosniff.",

    "Missing Referrer-Policy":
        "Set an appropriate Referrer-Policy, such as "
        "strict-origin-when-cross-origin.",

    "Cookie missing Secure":
        "Set the Secure attribute on cookies transmitted "
        "over HTTPS.",

    "Cookie missing HttpOnly":
        "Set HttpOnly for cookies that should not be "
        "accessible to client-side JavaScript.",

    "Password form uses GET":
        "Use POST for password submission and ensure "
        "the connection uses HTTPS.",

    "Password form served over HTTP":
        "Serve password forms over HTTPS and redirect "
        "HTTP requests to HTTPS.",

    "Potential SQL Injection":
        "Use parameterized queries or prepared statements. "
        "Never concatenate untrusted input into SQL queries.",

    "Reflected Input Detected":
        "Apply context-aware output encoding and validate "
        "untrusted input. Investigate whether reflected "
        "content can execute as JavaScript.",

    "Potential Open Redirect":
        "Avoid accepting arbitrary redirect destinations. "
        "Use an allowlist of trusted internal destinations.",

    "Potential Directory Listing":
        "Disable automatic directory indexing on the web "
        "server and restrict access to sensitive directories."
}


def get_remediation(issue):
    return REMEDIATION.get(
        issue,
        "Review the observation manually and assess "
        "whether it presents a security risk."
    )
