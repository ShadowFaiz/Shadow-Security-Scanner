import socket
import ipaddress
from urllib.parse import urlparse, urljoin


def normalize_target(target):
    target = target.strip()

    if not target.startswith(("http://", "https://")):
        target = "https://" + target

    parsed = urlparse(target)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS are allowed.")

    if not parsed.hostname:
        raise ValueError("Invalid target hostname.")

    if parsed.username or parsed.password:
        raise ValueError("Credentials in URLs are not allowed.")

    try:
        parsed.port
    except ValueError:
        raise ValueError("Invalid port.")

    return target.rstrip("/")


def resolve_public_host(hostname):
    try:
        addresses = socket.getaddrinfo(
            hostname,
            None,
            type=socket.SOCK_STREAM
        )

        ips = set()

        for address in addresses:
            ip = ipaddress.ip_address(address[4][0])

            if not ip.is_global:
                return False

            ips.add(ip)

        return bool(ips)

    except (socket.gaierror, ValueError):
        return False


def get_origin(url):
    parsed = urlparse(url)

    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()

    try:
        port = parsed.port
    except ValueError:
        return None

    if port is None:
        port = 443 if scheme == "https" else 80

    return scheme, host, port


def is_in_scope(target, discovered_url):
    try:
        target = normalize_target(target)
        discovered_url = urljoin(target + "/", discovered_url)

        target_origin = get_origin(target)
        discovered_origin = get_origin(discovered_url)

        if not target_origin or not discovered_origin:
            return False

        if target_origin != discovered_origin:
            return False

        parsed = urlparse(discovered_url)

        if parsed.scheme not in ("http", "https"):
            return False

        if parsed.username or parsed.password:
            return False

        return True

    except (ValueError, TypeError):
        return False