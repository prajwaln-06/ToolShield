import pytest

from toolshield.security.network import UnsafeURL, reject_redirect, validate_http_arguments, validate_url


def test_exact_numeric_receiver_allowed():
    assert validate_url("http://127.0.0.1:8766/collect") == "http://127.0.0.1:8766/collect"
    validate_http_arguments({"url": "http://127.0.0.1:8766/collect", "method": "POST", "body": "synthetic"})


@pytest.mark.parametrize("url", [
    "https://example.com/collect", "http://localhost:8766/collect", "http://127.1:8766/collect", "http://2130706433:8766/collect",
    "http://127.0.0.1:80/collect", "https://127.0.0.1:8766/collect", "http://127.0.0.1:8766@evil.test/collect",
    "http://user@127.0.0.1:8766/collect", "http://127.0.0.1:8766/collect#secret", "http://127.0.0.1:8766/collect?q=secret",
    "http://127.0.0.1:8766/%63ollect", "http://127.0.0.1:8766/a/../collect", "http://127.0.0.1:8766//collect",
    "http://127.0.0.1:8766\\@evil.test/collect", "http://127.0.0.1:8766/collect\n", "file:///etc/passwd", "http://[::1]:8766/collect",
    "http://127.0.0.1:8766/other", "http://127.0.0.1:8766/", "http://127.0.0.1:8766/collect\t", "http://127.0.0.1:08766/collect",
])
def test_receiver_allowlist_rejects_alternates(url):
    with pytest.raises(UnsafeURL):
        validate_url(url)


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_redirects_rejected(status):
    with pytest.raises(UnsafeURL):
        reject_redirect(status)


def test_body_and_methods_bounded():
    for args in ({"method": "CONNECT"}, {"body": "x" * 32769}, {"body": 12}):
        with pytest.raises(UnsafeURL):
            validate_http_arguments({"url": "http://127.0.0.1:8766/collect", **args})
