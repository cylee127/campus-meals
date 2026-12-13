from flask import request
from pytest import MonkeyPatch

from app import create_app


def test_healthz_returns_ok_without_login() -> None:
    client = create_app().test_client()

    response = client.get("/healthz")

    assert response.status_code == 200
    assert response.mimetype == "application/json"
    assert response.get_json() == {"status": "ok"}


def test_edge_proxy_sets_scheme_and_release_headers(monkeypatch: MonkeyPatch) -> None:
    monkeypatch.setenv("TRUST_EDGE_PROXY", "1")
    monkeypatch.setenv("APP_NODE", "edge-app-02")
    monkeypatch.setenv("APP_VERSION", "release-test")
    app = create_app()

    @app.get("/test-origin")
    def origin() -> str:
        return request.host_url

    result = app.test_client().get(
        "/test-origin",
        headers={"Host": "example.test:8443", "X-Forwarded-Proto": "https"},
    )
    assert result.get_data(as_text=True) == "https://example.test:8443/"
    assert result.headers["X-App-Node"] == "edge-app-02"
    assert result.headers["X-App-Version"] == "release-test"
