import socket
import ipaddress


def validate_public_destination(host, port):
    try:
        addresses = socket.getaddrinfo(
            host,
            port,
            type=socket.SOCK_STREAM
        )
    except socket.gaierror:
        raise ValueError("Hostname resolution failed.")

    resolved = set()

    for item in addresses:
        address = ipaddress.ip_address(item[4][0])

        if not address.is_global:
            raise ValueError(
                "Destination contains a non-public IP."
            )

        resolved.add(address)

    if not resolved:
        raise ValueError("No valid destination addresses.")

    return resolved