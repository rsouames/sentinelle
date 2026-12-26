import ssl

import httpx
import pytest

from sentinelle.net.http import MAX_BODY_BYTES, HttpCertificateError, HttpClient, HttpError


def client(handler: object) -> HttpClient:
    return HttpClient(transport=httpx.MockTransport(handler))  # type: ignore[arg-type]


def test_returns_status_and_text() -> None:
    response = client(lambda _: httpx.Response(200, text="bonjour")).get("https://example.ch/")
    assert (response.status, response.text) == (200, "bonjour")


def test_does_not_follow_redirects() -> None:
    handler = lambda _: httpx.Response(302, headers={"location": "https://other.ch"})  # noqa: E731
    assert client(handler).get("https://example.ch/").status == 302


def test_identifies_itself_and_sends_only_get() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200)

    client(handler).get("https://example.ch/")
    assert [request.method for request in seen] == ["GET"]
    assert seen[0].headers["user-agent"].startswith("sentinelle/")


def test_stops_reading_oversized_bodies() -> None:
    response = client(lambda _: httpx.Response(200, content=b"a" * (MAX_BODY_BYTES * 3))).get(
        "https://example.ch/"
    )
    assert len(response.text) == MAX_BODY_BYTES


def test_network_failures_become_http_errors() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("slow", request=request)

    with pytest.raises(HttpError, match=r"example\.ch"):
        client(handler).get("https://example.ch/")


def test_certificate_failures_are_distinguished() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("bad", request=request) from ssl.SSLCertVerificationError("self")

    with pytest.raises(HttpCertificateError):
        client(handler).get("https://example.ch/")


def test_refuses_compressed_replies() -> None:
    # A few hundred bytes can expand to gigabytes.
    handler = lambda _: httpx.Response(  # noqa: E731
        200, headers={"content-encoding": "gzip"}, stream=httpx.ByteStream(b"never decoded")
    )
    with pytest.raises(HttpError, match="compressed"):
        client(handler).get("https://example.ch/")


def test_asks_for_uncompressed_replies() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200)

    client(handler).get("https://example.ch/")
    assert seen[0].headers["accept-encoding"] == "identity"


def test_real_connections_go_through_the_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")  # a proxy would bypass the guard
    monkeypatch.setattr("sentinelle.net.guarded.resolve", lambda host, port: ["127.0.0.1"])
    with pytest.raises(HttpError, match="public"):
        HttpClient().get("https://example.ch/")


def test_returns_every_header_in_lower_case() -> None:
    reply = httpx.Response(200, headers=[("X-A", "1"), ("x-a", "2, 3"), ("X-B", "")])
    headers = client(lambda _: reply).get("https://example.ch/").headers
    assert headers["x-a"] == ("1", "2, 3")
    assert headers["x-b"] == ("",)


def test_an_impossible_address_is_an_http_error() -> None:
    # A hostile redirect can lead to one.
    with pytest.raises(HttpError, match="address"):
        client(lambda _: httpx.Response(200)).get("https://example.ch/" + "a" * 70_000)
