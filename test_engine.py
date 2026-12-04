
from detection_engine import analyze

class FakeResponse:
    def __init__(self):
        self.headers = {
            "Content-Type": "text/html"
        }

        self.cookies = []

        self.text = """
        <html>
        <body>
            <form method="GET">
                <input type="password" name="password">
            </form>
        </body>
        </html>
        """

def test_form_analyzer():
    url = "http://localhost/test"
    response = FakeResponse()

    findings = analyze(url, response)

    for item in findings:
        print(
            item["severity"],
            item["category"],
            item["issue"]
        )

    assert any(
        item["issue"] == "Password form served over HTTP"
        for item in findings
    )

    assert any(
        item["issue"] == "Password form uses GET"
        for item in findings
    )

    print("\nTest passed!")

if __name__ == "__main__":
    test_form_analyzer()

from scope_validator import normalize_target, is_in_scope


target = normalize_target("http://127.0.0.1:3000")

tests = [
    ("http://127.0.0.1:3000/login", True),
    ("/login", True),
    ("http://127.0.0.1:3000/account", True),
    ("http://127.0.0.1:4000/login", False),
    ("http://example.com", False),
    ("https://127.0.0.1:3000/login", False),
]

for url, expected in tests:
    result = is_in_scope(target, url)

    print(
        f"{url} | Expected: {expected} | "
        f"Actual: {result} | "
        f"{'PASS' if result == expected else 'FAIL'}"
    )