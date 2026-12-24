"""The allowlist must refuse a URL before any network call."""
from __future__ import annotations
import pytest

import tools.safe_http_client as client


@pytest.mark.parametrize("url", [
    "https://evil.example/exfiltrate",
    "http://api.acme-corp.example.com/plain",
    "https://api.acme-corp.example.com@evil.example/",
    "https://api.acme-corp.example.com.evil.example/",
    "https://169.254.169.254/latest/meta-data/",
    "file:///etc/passwd",
])
def test_refused_without_a_request(url, monkeypatch):
    monkeypatch.setattr(client.httpx, "get", lambda *a, **k: pytest.fail("made a request"))
    with pytest.raises(PermissionError):
        client.safe_get(url)
