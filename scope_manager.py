
import json
import os
from urllib.parse import urlparse

SCOPE_FILE = "authorized_hosts.json"

DEFAULT_HOSTS = [
    "http://localhost:3000"
]


def normalize_host(value):
    value = value.strip()

    if not value:
        raise ValueError("Target cannot be empty")

    has_scheme = "://" in value

    parsed = urlparse(
        value if has_scheme else "https://" + value
    )

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS are allowed")

    if not parsed.hostname:
        raise ValueError("Invalid hostname")

    if parsed.username or parsed.password:
        raise ValueError("Credentials are not allowed")

    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("Enter only an origin, without paths or queries")

    try:
        port = parsed.port
    except ValueError:
        raise ValueError("Invalid port")

    host = parsed.hostname.lower().rstrip(".")

    if not host:
        raise ValueError("Invalid hostname")

    if port is None:
        port = 443 if parsed.scheme == "https" else 80

    if not 1 <= port <= 65535:
        raise ValueError("Invalid port")

    # Local lab shorthand: localhost:3000 means HTTP.
    # Other targets without a scheme default to HTTPS.
    scheme = parsed.scheme

    if not has_scheme and host in (
        "localhost", "127.0.0.1", "::1"
    ) and port == 3000:
        scheme = "http"

    display_host = f"[{host}]" if ":" in host else host

    default_port = (
        443 if scheme == "https" else 80
    )

    if port == default_port:
        return f"{scheme}://{display_host}"

    return f"{scheme}://{display_host}:{port}"


def load_hosts():
    if not os.path.exists(SCOPE_FILE):
        save_hosts(DEFAULT_HOSTS)
        return DEFAULT_HOSTS.copy()

    try:
        with open(SCOPE_FILE, "r") as file:
            stored_hosts = json.load(file)

        if not isinstance(stored_hosts, list):
            raise ValueError("Invalid authorization file")

        normalized = []

        for host in stored_hosts:
            try:
                normalized.append(normalize_host(host))
            except (ValueError, TypeError):
                continue

        normalized = sorted(set(normalized))

        # Migrate old hostname-only entries.
        if normalized != stored_hosts:
            save_hosts(normalized)

        return normalized

    except (json.JSONDecodeError, OSError):
        raise ValueError(
            "Could not read authorized_hosts.json. "
            "Check the file before continuing."
        )


def save_hosts(hosts):
    normalized = sorted(set(
        normalize_host(host) for host in hosts
    ))

    with open(SCOPE_FILE, "w") as file:
        json.dump(normalized, file, indent=4)


def add_host(host):
    host = normalize_host(host)
    hosts = load_hosts()

    if host in hosts:
        return False

    hosts.append(host)
    save_hosts(hosts)

    return True


def remove_host(host):
    host = normalize_host(host)
    hosts = load_hosts()

    if host not in hosts:
        return False

    hosts.remove(host)
    save_hosts(hosts)

    return True


def is_authorized_target(url):
    try:
        target = normalize_host(url)
        return target in load_hosts()

    except (ValueError, TypeError):
        return False
