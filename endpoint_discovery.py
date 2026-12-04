
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse, urldefrag
import re

MAX_ENDPOINTS = 200
MAX_FORMS = 50
MAX_FIELDS = 30

CSRF_NAMES = {
    "csrf", "csrf_token", "_csrf",
    "authenticity_token",
    "__requestverificationtoken"
}


def same_origin(base_url, candidate_url):
    base = urlparse(base_url)
    candidate = urlparse(candidate_url)

    def port(parsed):
        return parsed.port or (
            443 if parsed.scheme == "https" else 80
        )

    return (
        base.scheme.lower() == candidate.scheme.lower()
        and base.hostname.lower() == candidate.hostname.lower()
        and port(base) == port(candidate)
    )


def discover_endpoints(page_url, html):
    soup = BeautifulSoup(html, "html.parser")

    endpoints = []
    forms = []
    seen = set()

    def add_endpoint(url, method="GET", source="link"):
        url, _ = urldefrag(url)

        if not same_origin(page_url, url):
            return

        key = (url, method.upper())

        if key in seen or len(endpoints) >= MAX_ENDPOINTS:
            return

        seen.add(key)

        endpoints.append({
            "url": url,
            "method": method.upper(),
            "source": source
        })

    # Discover normal links.
    for tag in soup.find_all("a", href=True):
        add_endpoint(
            urljoin(page_url, tag["href"]),
            "GET",
            "link"
        )

    # Discover forms and their fields.
    for form in soup.find_all("form")[:MAX_FORMS]:
        method = form.get("method", "GET").upper()

        if method not in ("GET", "POST"):
            continue

        action = urljoin(
            page_url,
            form.get("action") or page_url
        )

        action, _ = urldefrag(action)

        if not same_origin(page_url, action):
            continue

        fields = []

        for element in form.find_all(
            ["input", "textarea", "select", "button"]
        )[:MAX_FIELDS]:

            name = element.get("name")

            if not name:
                continue

            field_type = (
                element.get("type", "text").lower()
                if element.name != "textarea"
                else "textarea"
            )

            fields.append({
                "name": name,
                "type": field_type,
                "sensitive": (
                    field_type in (
                        "password", "file", "hidden"
                    )
                    or name.lower() in CSRF_NAMES
                )
            })

        form_info = {
            "page_url": page_url,
            "action": action,
            "method": method,
            "fields": fields,
            "has_password": any(
                field["type"] == "password"
                for field in fields
            ),
            "has_csrf_token": any(
                field["name"].lower() in CSRF_NAMES
                for field in fields
            )
        }

        forms.append(form_info)

        add_endpoint(
            action,
            method,
            "form"
        )

    # Discover API routes from script references.
    api_pattern = re.compile(
        r"""["'](/(?:api|rest|graphql|v\d+)/[^"']*)["']""",
        re.IGNORECASE
    )

    for script in soup.find_all("script"):
        script_text = script.string or script.get_text()

        for match in api_pattern.findall(script_text):
            add_endpoint(
                urljoin(page_url, match),
                "GET",
                "javascript"
            )

    return {
        "page_url": page_url,
        "endpoints": endpoints,
        "forms": forms
    }
