"""The command line (DESIGN 9.2): flags to config to exit status.

The contract: 0 on a requested shutdown, the agent's status (or 1) when the
agent died, 2 for usage or start-up errors. The key never comes from a
`--key VALUE` flag (command lines show up in `ps`), only from `--key-file`
or the environment.
"""

from __future__ import annotations

import base64
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from harness import Files, agent_env, make_self_signed_cert

from acp_demux.auth import (
    HandshakeRequest,
    Headers,
    NoAuth,
    SharedKeyAuth,
)
from acp_demux.cli import build_config, build_parser, main

pytestmark = pytest.mark.asyncio


def parse(argv: list[str]) -> Any:
    """Build the config the CLI would build for these arguments."""
    args = build_parser().parse_args(argv)
    return build_config(args)


def basic(user: str, key: str) -> str:
    """The Authorization header value for HTTP Basic credentials."""
    return "Basic " + base64.b64encode(f"{user}:{key}".encode()).decode()


async def test_defaults_map_onto_the_config() -> None:
    """Every flag has a default; the agent command follows the dashdash."""
    config = parse(["--", "opencode", "acp"])
    assert config.agent.argv == ("opencode", "acp")
    assert config.host == "127.0.0.1"
    assert config.port == 4097
    assert config.path == "/"
    assert config.ssl is None
    assert isinstance(config.authenticator, NoAuth)
    assert config.allowed_origins is None
    assert config.protocol_version is None
    assert config.client_capabilities is None
    assert config.tickets is True
    assert config.insecure is False
    assert config.limits.max_message_size == 32 << 20
    assert config.limits.max_connections == 64
    assert config.limits.ping_interval == 20.0
    assert config.limits.shutdown_grace == 5.0
    assert config.agent.cwd is None


async def test_flags_map_onto_the_config(tmp_path: Path) -> None:
    """Each flag lands in the place the design says."""
    key_file = tmp_path / "key"
    key_file.write_text("sekrit\n")
    caps_file = tmp_path / "caps.json"
    caps_file.write_text('{"elicitation": {}}')
    cert, key = make_self_signed_cert(str(tmp_path))
    config = parse(
        [
            "--host",
            "10.0.0.1",
            "--port",
            "5000",
            "--path",
            "/acp",
            "--tls-cert",
            cert,
            "--tls-key",
            key,
            "--key-file",
            str(key_file),
            "--key-user",
            "alice",
            "--no-tickets",
            "--allow-origin",
            "https://a.example",
            "--allow-origin",
            "https://b.example",
            "--insecure",
            "--protocol-version",
            "2",
            "--client-capabilities",
            str(caps_file),
            "--max-message-size",
            "1000000",
            "--max-connections",
            "5",
            "--ping-interval",
            "7",
            "--shutdown-grace",
            "2",
            "--cwd",
            "/work",
            "--",
            "opencode",
            "acp",
            "--flag",
        ]
    )
    assert config.agent.argv == ("opencode", "acp", "--flag")
    assert config.agent.cwd == "/work"
    assert config.host == "10.0.0.1"
    assert config.port == 5000
    assert config.path == "/acp"
    assert config.ssl is not None
    assert isinstance(config.authenticator, SharedKeyAuth)
    assert config.allowed_origins == ("https://a.example", "https://b.example")
    assert config.protocol_version == 2
    assert config.client_capabilities == {"elicitation": {}}
    assert config.tickets is False
    assert config.insecure is True
    assert config.limits.max_message_size == 1000000
    assert config.limits.max_connections == 5
    assert config.limits.ping_interval == 7.0
    assert config.limits.shutdown_grace == 2.0
    # The key file was read (stripped) into the shared-key authenticator.
    authenticator = config.authenticator
    assert isinstance(authenticator, SharedKeyAuth)
    principal = await authenticator.authenticate(_handshake(basic("alice", "sekrit")))
    assert principal.subject == "alice"


async def test_key_from_environment(monkeypatch: Any) -> None:
    """ACP_DEMUX_KEY is the alternative to --key-file."""
    monkeypatch.setenv("ACP_DEMUX_KEY", "envkey")
    config = parse(["--", "agent"])
    assert isinstance(config.authenticator, SharedKeyAuth)
    principal = await config.authenticator.authenticate(
        _handshake(basic("u", "envkey"))
    )
    assert principal.subject == "u"

    monkeypatch.setenv("ACP_DEMUX_KEY", "")
    config = parse(["--", "agent"])
    assert isinstance(config.authenticator, NoAuth)


def _handshake(authorization: str) -> HandshakeRequest:
    """The authenticator's view of a request carrying this header."""
    return HandshakeRequest(
        method="GET", path="/", headers=Headers((("Authorization", authorization),))
    )


async def test_key_user_is_enforced_by_shared_key(tmp_path: Path) -> None:
    """The key file plus --key-user produce a username-checked Basic auth."""
    key_file = tmp_path / "key"
    key_file.write_text("sekrit")
    config = parse(["--key-file", str(key_file), "--key-user", "alice", "--", "agent"])
    assert isinstance(config.authenticator, SharedKeyAuth)
    ok = await config.authenticator.authenticate(_handshake(basic("alice", "sekrit")))
    assert ok.subject == "alice"
    with pytest.raises(Exception):
        await config.authenticator.authenticate(_handshake(basic("bob", "sekrit")))


async def test_bad_usage_and_files_exit_two(tmp_path: Path, capsys: Any) -> None:
    """No agent command, an unreadable TLS pair, a bad capabilities file
    and a missing key file are all exit 2."""
    assert main([]) == 2
    assert "no agent command" in capsys.readouterr().err
    assert main(["--tls-cert", "/nope.pem", "--", "agent"]) == 2
    bad_caps = tmp_path / "caps.json"
    bad_caps.write_text("[1, 2]")
    assert main(["--client-capabilities", str(bad_caps), "--", "agent"]) == 2
    assert main(["--key-file", "/nope-key", "--", "agent"]) == 2
    caps_not_object = tmp_path / "c2.json"
    caps_not_object.write_text("42")
    assert main(["--client-capabilities", str(caps_not_object), "--", "agent"]) == 2


async def test_main_serves_until_the_agent_dies() -> None:
    """A full run in a real process: the server comes up, the agent exits
    with a status, and the command line exits with it."""
    files = Files()
    env = agent_env(files, EXIT_AFTER=3)
    env["FAKE_AGENT_VERSION"] = "1"
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "acp_demux",
            "--port",
            "0",
            "--protocol-version",
            "1",
            "--log-level",
            "error",
            "--",
            sys.executable,
            os.path.join(os.path.dirname(__file__), "fake_agent.py"),
        ],
        capture_output=True,
        text=True,
        check=False,
        env=env,
        timeout=60,
        cwd=os.path.dirname(os.path.dirname(__file__)),
    )
    assert result.returncode == 3, result.stderr


async def test_python_dash_m_entry_point() -> None:
    """python -m acp_demux is the same command; a usage error exits 2
    and --help works."""
    result = subprocess.run(
        [sys.executable, "-m", "acp_demux"],
        capture_output=True,
        text=True,
        check=False,
        cwd=os.path.dirname(os.path.dirname(__file__)),
    )
    assert result.returncode == 2
    result = subprocess.run(
        [sys.executable, "-m", "acp_demux", "--help"],
        capture_output=True,
        text=True,
        check=False,
        cwd=os.path.dirname(os.path.dirname(__file__)),
    )
    assert result.returncode == 0
    assert "--protocol-version" in result.stdout
    # The bottom of --help carries the self-signed certificate recipe.
    assert "secp384r1" in result.stdout
    assert "subjectAltName=DNS:localhost,IP:127.0.0.1" in result.stdout
