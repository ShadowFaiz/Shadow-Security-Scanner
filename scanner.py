from scope_manager import is_authorized_target
from finding_manager import deduplicate_findings
from detection_engine import analyze
from active_scanner import run_active_checks
import requests
import socket
import ipaddress
from endpoint_discovery import discover_endpoints
from security_summary import generate_security_summary

from urllib.parse import urlparse, urljoin, urldefrag
from collections import deque
from bs4 import BeautifulSoup

MAX_PAGES = 100
MAX_ACTIVE_PAGES = 10
MAX_ACTIVE_REQUESTS = 100

REQUEST_TIMEOUT = 8
MAX_RESPONSE_SIZE = 1_000_000

USER_AGENT = "ShadowWebSecurityScanner/2.0"



def validate_target(url):
    url = url.strip()

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS are allowed.")

    if not parsed.hostname:
        raise ValueError("Invalid hostname.")

    if parsed.username or parsed.password:
        raise ValueError("URL credentials are prohibited.")

    try:
        port = parsed.port or (
            443 if parsed.scheme == "https" else 80
        )
    except ValueError:
        raise ValueError("Invalid port.")

    host = parsed.hostname.lower().rstrip(".")

    # Authorize the origin, not the individual path or query.
    # This allows active tests to use query parameters while
    # keeping the exact authorized scheme, host and port.
    origin = f"{parsed.scheme}://{parsed.netloc}"

    if not is_authorized_target(origin):
        raise ValueError(
            "Target origin is not in the authorized target list."
        )

    # Explicit localhost Juice Shop lab exception.
    is_local_lab = (
        parsed.scheme == "http"
        and host in ("localhost", "127.0.0.1", "::1")
        and port == 3000
    )

    try:
        addresses = socket.getaddrinfo(
            host,
            port,
            type=socket.SOCK_STREAM
        )
    except socket.gaierror:
        raise ValueError("Hostname resolution failed.")

    resolved_ips = [
        ipaddress.ip_address(item[4][0])
        for item in addresses
    ]

    if not resolved_ips:
        raise ValueError("Hostname did not resolve to an IP address.")

    if is_local_lab:
        if not all(ip.is_loopback for ip in resolved_ips):
            raise ValueError(
                "Local lab hostname did not resolve exclusively "
                "to loopback addresses."
            )
    else:
        for ip in resolved_ips:
            if not ip.is_global:
                raise ValueError(
                    "Target resolves to a non-public IP address."
                )

    return url.rstrip("/")


def same_origin(base, candidate):
    a = urlparse(base)
    b = urlparse(candidate)

    def effective_port(parsed):
        return parsed.port or (
            443 if parsed.scheme == "https" else 80
        )

    return (
        a.scheme.lower() == b.scheme.lower()
        and a.hostname.lower() == b.hostname.lower()
        and effective_port(a) == effective_port(b)
    )


def safe_get(session, target, test_url):
    response = None

    try:
        validated = validate_target(test_url)

        if not same_origin(target, validated):
            return None

        response = session.get(
            validated,
            timeout=REQUEST_TIMEOUT,
            allow_redirects=False,
            stream=True
        )

        content_length = response.headers.get(
            "Content-Length"
        )

        if content_length:
            try:
                if int(content_length) > MAX_RESPONSE_SIZE:
                    response.close()
                    return None
            except ValueError:
                response.close()
                return None

        body = response.raw.read(
            MAX_RESPONSE_SIZE + 1,
            decode_content=True
        )

        if len(body) > MAX_RESPONSE_SIZE:
            response.close()
            return None

        response._content = body
        response._content_consumed = True

        return response

    except (
        requests.RequestException,
        ValueError,
        OSError
    ):
        if response is not None:
            response.close()

        return None



def scan_site(target):
    target = validate_target(target)

    visited = set()
    queue = deque([target])
    findings = []
    pages = []
    discovered_endpoints = []
    discovered_forms = []

    session = requests.Session()
    session.headers["User-Agent"] = USER_AGENT

    active_requests = 0

    def bounded_active_get(test_url):
        nonlocal active_requests

        if active_requests >= MAX_ACTIVE_REQUESTS:
           return None

        active_requests += 1

        return safe_get(
            session,
            target,
            test_url
        )

    while queue and len(visited) < MAX_PAGES:

        url = queue.popleft()

        if url in visited:
            continue

        if not same_origin(target, url):
            continue

        visited.add(url)

        try:
            response = session.get(
                url,
                timeout=REQUEST_TIMEOUT,
                allow_redirects=False,
                stream=True
            )

            # Do not follow redirects automatically.
            if response.is_redirect or response.is_permanent_redirect:
                response.close()
                continue

            content_length = response.headers.get(
                "Content-Length"
            )

            if content_length:
                try:
                    if int(content_length) > MAX_RESPONSE_SIZE:
                        response.close()
                        continue
                except ValueError:
                    response.close()
                    continue

            body = response.raw.read(
                MAX_RESPONSE_SIZE + 1,
                decode_content=True
            )

            response.close()

            if len(body) > MAX_RESPONSE_SIZE:
                continue

            response._content = body
            response._content_consumed = True

            pages.append({
                "url": url,
                "status": response.status_code
            })

            # Run passive vulnerability checks.
            findings.extend(analyze(url, response))

            discovery = discover_endpoints(
                url,
                response.text
            )

            discovered_endpoints.extend(
               discovery["endpoints"]
            )

            discovered_forms.extend(
               discovery["forms"]
            )

            # Run controlled active checks on the first
            # 10 crawled pages.
            # Run active checks on a maximum of 10 pages
            # and 100 additional requests per scan.
            if (
                 len(visited) <= MAX_ACTIVE_PAGES
                 and active_requests < MAX_ACTIVE_REQUESTS
                ):
                findings.extend(
                    run_active_checks(
                     url,
                     bounded_active_get
                    )
                 )

            content_type = response.headers.get(
                "Content-Type", ""
            )

            if "text/html" not in content_type.lower():
                continue

            soup = BeautifulSoup(body, "html.parser")

            for link in soup.find_all("a", href=True):

                new_url = urljoin(
                    url,
                    link["href"]
                )

                new_url, _ = urldefrag(new_url)

                if not same_origin(target, new_url):
                    continue

                if (
                    new_url not in visited
                    and new_url not in queue
                ):
                    queue.append(new_url)

        except requests.RequestException as exc:

            findings.append({
                "url": url,
                "issue": "Request error",
                "severity": "Info",
                "evidence": str(exc),
                "category": "Scanner",
                "confidence": "Low"
            })

    final_findings = deduplicate_findings(findings)

    summary = generate_security_summary(
        final_findings,
        pages,
        discovered_endpoints,
        discovered_forms
    )

    return {
        "target": target,
        "pages": pages,
        "findings": final_findings,
        "endpoints": discovered_endpoints,
        "forms": discovered_forms,
        "summary": summary
    }
