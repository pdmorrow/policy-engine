# Copyright (c) Peter Morrow

"""
Engine API-token authentication, end to end.

With POLICY_ENGINE_API_TOKEN set:
  - API routes (/graphql, /metrics, /schema.graphql, /playground, /ws/*) need
    the token; /health never does.
  - The web UI's static files and SPA routes are public (the browser has to
    load them before it can prompt for a token).
  - CORS preflights are answered without a token, and 401s carry CORS headers.
  - WebSockets accept the token as ?token= (browsers can't set headers on an
    upgrade); other routes refuse the query form.
"""

import pytest

from .conftest import BASE_URL

pytestmark = pytest.mark.usefixtures("policy_engine_with_token")

_ORIGIN = "http://ui.example"
_WS_HEADERS = (
    "-H 'Connection: Upgrade' -H 'Upgrade: websocket' "
    "-H 'Sec-WebSocket-Version: 13' "
    "-H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ=='"
)


def _curl(node, args: str) -> str:
    """Run curl on the node; return its -w output (status code, headers…)."""
    # A successful WS upgrade keeps the connection open until --max-time, so
    # curl exits non-zero there; the status code is still printed.
    return node.ssh_command(f"curl -s --max-time 3 {args} || true", timeout=15).strip()


def _status(node, path: str, extra: str = "", method: str = "GET") -> str:
    return _curl(
        node,
        f"-o /dev/null -w '%{{http_code}}' -X {method} {extra} '{BASE_URL}{path}'",
    )


def _auth(token: str) -> str:
    return f"-H 'Authorization: Bearer {token}'"


_GQL = "-H 'Content-Type: application/json' -d '{\"query\":\"{ __typename }\"}'"

_PROTECTED = [
    ("POST", "/graphql", _GQL),
    ("GET", "/graphql", ""),
    ("GET", "/playground", ""),
    ("GET", "/schema.graphql", ""),
    ("GET", "/metrics", ""),
]


class TestApiRoutesNeedToken:
    @pytest.mark.parametrize("method,path,extra", _PROTECTED)
    def test_without_token_is_401(self, nodes, method, path, extra):
        assert _status(nodes["server"], path, extra, method) == "401"

    @pytest.mark.parametrize("method,path,extra", _PROTECTED)
    def test_wrong_token_is_401(self, nodes, method, path, extra):
        status = _status(nodes["server"], path, f"{extra} {_auth('wrong')}", method)
        assert status == "401"

    @pytest.mark.parametrize("method,path,extra", _PROTECTED)
    def test_right_token_is_200(self, nodes, api_token, method, path, extra):
        status = _status(nodes["server"], path, f"{extra} {_auth(api_token)}", method)
        assert status == "200"

    def test_health_is_public(self, nodes):
        assert _status(nodes["server"], "/health") == "200"

    def test_empty_bearer_is_401(self, nodes):
        assert (
            _status(nodes["server"], "/metrics", "-H 'Authorization: Bearer '") == "401"
        )

    def test_query_token_refused_outside_ws(self, nodes, api_token):
        assert _status(nodes["server"], f"/metrics?token={api_token}") == "401"


class TestWebUiIsPublic:
    @pytest.mark.parametrize("path", ["/", "/index.html", "/some/spa/route"])
    def test_ui_paths_load_without_token(self, nodes, path):
        assert _status(nodes["server"], path) == "200"

    def test_ui_assets_load_without_token(self, nodes):
        server = nodes["server"]
        asset = server.ssh_command(
            "ls /usr/share/policy-engine-web/assets/ | grep '\\.js$' | head -1",
            timeout=10,
        ).strip()
        assert asset, "policy-engine-web assets not installed"
        assert _status(server, f"/assets/{asset}") == "200"


class TestCors:
    def test_preflight_answered_without_token(self, nodes):
        out = _curl(
            nodes["server"],
            f"-o /dev/null -D - -X OPTIONS -H 'Origin: {_ORIGIN}' "
            "-H 'Access-Control-Request-Method: POST' "
            "-H 'Access-Control-Request-Headers: authorization, content-type' "
            f"'{BASE_URL}/graphql'",
        ).lower()
        assert out.startswith("http/1.1 200"), out
        assert "access-control-allow-origin" in out, out

    def test_401_carries_cors_headers(self, nodes):
        out = _curl(
            nodes["server"],
            f"-o /dev/null -D - -X POST -H 'Origin: {_ORIGIN}' {_GQL} '{BASE_URL}/graphql'",
        ).lower()
        assert out.startswith("http/1.1 401"), out
        assert "access-control-allow-origin" in out, out


@pytest.mark.parametrize("path", ["/ws/events", "/ws/rule-events"])
class TestWebSocketAuth:
    def test_without_token_is_401(self, nodes, path):
        assert _status(nodes["server"], path, _WS_HEADERS) == "401"

    def test_wrong_query_token_is_401(self, nodes, path):
        assert _status(nodes["server"], f"{path}?token=wrong", _WS_HEADERS) == "401"

    def test_query_token_upgrades(self, nodes, api_token, path):
        assert (
            _status(nodes["server"], f"{path}?token={api_token}", _WS_HEADERS) == "101"
        )

    def test_header_token_upgrades(self, nodes, api_token, path):
        status = _status(nodes["server"], path, f"{_WS_HEADERS} {_auth(api_token)}")
        assert status == "101"
