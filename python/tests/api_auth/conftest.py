# Copyright (c) Peter Morrow

"""
Fixtures for the engine API-token (POLICY_ENGINE_API_TOKEN) test package.

Starts policy-engine with a token set through a systemd drop-in, alongside the
policy-engine-web package so the static web UI is served. The drop-in is
removed on teardown so other packages start with auth disabled.
"""

import logging
import secrets
import time

import pytest

from netsim.testkit.systemd_utils import restart_service, stop_service

logger = logging.getLogger(__name__)

BASE_URL = "http://127.0.0.1:8080"

_SYSTEMD_OVERRIDE_DIR = "/etc/systemd/system/policy-engine.service.d"
_SYSTEMD_OVERRIDE_FILE = f"{_SYSTEMD_OVERRIDE_DIR}/api-auth-test.conf"

_HTTP_READY_TIMEOUT = 30
_HTTP_READY_INTERVAL = 0.5


def _wait_for_health(node, timeout: int = _HTTP_READY_TIMEOUT) -> None:
    """Poll /health (always public) until the engine answers 200."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            out = node.ssh_command(
                f"curl -s -o /dev/null -w '%{{http_code}}' "
                f"--max-time 2 {BASE_URL}/health 2>/dev/null || true",
                timeout=10,
            )
            if out.strip() == "200":
                logger.info("policy-engine HTTP server is ready")
                return
        except Exception:
            pass
        time.sleep(_HTTP_READY_INTERVAL)
    pytest.fail(f"policy-engine did not become ready within {timeout}s")


@pytest.fixture(scope="package")
def api_token() -> str:
    """A random token for this run."""
    return secrets.token_hex(32)


@pytest.fixture(scope="package")
def policy_engine_with_token(nodes, install_user_packages, api_token):
    """Run policy-engine with POLICY_ENGINE_API_TOKEN set for the package."""
    server = nodes["server"]

    check = server.ssh_command(
        "systemctl cat policy-engine.service >/dev/null 2>&1 && echo EXISTS || echo MISSING"
    )
    if "MISSING" in check:
        pytest.skip(
            "policy-engine.service not installed (check 'packages' in the topology yaml)"
        )

    # Stop Suricata to prevent crash-loops on VMs that have it pre-installed.
    server.ssh_command(
        "sudo systemctl stop suricata 2>/dev/null || true && "
        "sudo systemctl disable suricata 2>/dev/null || true",
        timeout=15,
    )

    override = f"[Service]\nEnvironment=POLICY_ENGINE_API_TOKEN={api_token}\n"
    server.ssh_command(f"sudo mkdir -p {_SYSTEMD_OVERRIDE_DIR}", timeout=10)
    server.ssh_command_with_stdin(
        f"sudo tee {_SYSTEMD_OVERRIDE_FILE} >/dev/null", override, timeout=10
    )
    server.ssh_command(f"sudo chmod 600 {_SYSTEMD_OVERRIDE_FILE}", timeout=10)
    server.ssh_command("sudo systemctl daemon-reload", timeout=15)

    status = restart_service(server, "policy-engine")
    if not status.is_healthy:
        pytest.fail(f"Failed to start policy-engine: {status.status_text}")
    _wait_for_health(server)

    yield

    try:
        stop_service(server, "policy-engine")
    except Exception as e:
        logger.warning(f"Failed to stop policy-engine: {e}")
    server.ssh_command(
        f"sudo rm -f {_SYSTEMD_OVERRIDE_FILE} && sudo systemctl daemon-reload || true",
        timeout=15,
    )
