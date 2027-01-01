"""Smoke test for the fresh, isolated Compose service in CI."""

import re
from http.cookiejar import CookieJar
from urllib.parse import urlencode
from urllib.request import HTTPCookieProcessor, build_opener


def main(base="http://127.0.0.1:5000"):
    client = build_opener(HTTPCookieProcessor(CookieJar()))
    with client.open(base, timeout=10) as page:
        token = re.search(r'name="csrf" value="(\w+)"', page.read().decode())[1]
    with client.open(base + "/sample", urlencode(dict(csrf=token)).encode(), timeout=45) as page:
        assert b"Investigation overview" in page.read()
    with client.open(base + "/export?format=pdf", timeout=15) as page:
        assert page.read(5) == b"%PDF-"


if __name__ == "__main__":
    main()
