"""The command line: commands to config to exit status.

The contract: 0 on a requested shutdown, the agent's status (or 1) when the
agent died, 2 for usage or start-up errors. The key never comes from a
`--key VALUE` flag (command lines show up in `ps`), only from `--key-file`
or the environment. The generator commands write the two JSON files the
server accepts back: the logging setup and the client capabilities.
"""

from __future__ import annotations

import base64
import json
import os
import re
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
from acp_demux.cli import (
    build_config,
    default_capabilities,
    default_log_config,
    main,
)
from acp_demux.cli import run as run_command
from acp_demux.handshake import (
    V1_DEFAULT_CLIENT_CAPABILITIES,
    V2_DEFAULT_CAPABILITIES,
)

pytestmark = pytest.mark.asyncio

#: Parameters the run command owns that build_config does not: logging is
#: configured separately from the ServerConfig.
RUN_ONLY = ("log_config", "log_level")


def parse(argv: list[str]) -> Any:
    """Build the config the run command would build for these arguments."""
    ctx = run_command.make_context("run", argv)
    params = {key: value for key, value in ctx.params.items() if key not in RUN_ONLY}
    return build_config(**params)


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
    """Each flag lands in its ServerConfig field."""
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
    """A missing command, a missing agent command, an unreadable TLS pair,
    a bad capabilities file and a missing key file are all exit 2."""
    assert main([]) == 2
    assert "Missing command" in capsys.readouterr().err
    assert main(["run"]) == 2
    assert "no agent command" in capsys.readouterr().err
    assert main(["run", "--tls-cert", "/nope.pem", "--", "agent"]) == 2
    cert = tmp_path / "cert.pem"
    cert_key = tmp_path / "key.pem"
    cert.write_text("not a certificate")
    cert_key.write_text("not a key")
    assert (
        main(
            [
                "run",
                "--tls-cert",
                str(cert),
                "--tls-key",
                str(cert_key),
                "--",
                "agent",
            ]
        )
        == 2
    )
    bad_caps = tmp_path / "caps.json"
    bad_caps.write_text("[1, 2]")
    assert main(["run", "--client-capabilities", str(bad_caps), "--", "agent"]) == 2
    assert main(["run", "--key-file", "/nope-key", "--", "agent"]) == 2
    caps_not_object = tmp_path / "c2.json"
    caps_not_object.write_text("42")
    assert (
        main(["run", "--client-capabilities", str(caps_not_object), "--", "agent"]) == 2
    )
    assert main(["run", "--protocol-version", "3", "--", "agent"]) == 2


async def test_run_rejects_bad_log_config_files(tmp_path: Path, capsys: Any) -> None:
    """A missing, unparseable, non-object or invalid dictConfig file is
    exit 2 before anything is served."""
    assert main(["run", "--log-config", "/nope.json", "--", "agent"]) == 2
    not_json = tmp_path / "log.json"
    not_json.write_text("not json")
    assert main(["run", "--log-config", str(not_json), "--", "agent"]) == 2
    not_object = tmp_path / "log2.json"
    not_object.write_text("[1]")
    assert main(["run", "--log-config", str(not_object), "--", "agent"]) == 2
    no_version = tmp_path / "log3.json"
    no_version.write_text("{}")
    assert main(["run", "--log-config", str(no_version), "--", "agent"]) == 2
    assert "log-config" in capsys.readouterr().err


async def test_generate_log_config_writes_the_default(
    tmp_path: Path, capsys: Any
) -> None:
    """The generated file is the dictConfig run installs, with the chosen
    root level; it goes to FILE or to stdout."""
    target = tmp_path / "log.json"
    assert main(["generate-log-config", str(target)]) == 0
    assert json.loads(target.read_text()) == default_log_config("info")
    assert main(["generate-log-config", "--level", "debug", str(target)]) == 0
    spec = json.loads(target.read_text())
    assert spec["root"]["level"] == "DEBUG"
    assert spec == default_log_config("debug")
    # Without FILE the JSON goes to stdout.
    assert main(["generate-log-config"]) == 0
    assert json.loads(capsys.readouterr().out) == default_log_config("info")
    # Unknown levels and unwritable paths are usage errors.
    assert main(["generate-log-config", "--level", "nope"]) == 2
    assert main(["generate-log-config", str(tmp_path / "no" / "dir")]) == 2
    assert main(["generate-capabilities", str(tmp_path / "no" / "dir")]) == 2


async def test_help_lists_the_commands_and_the_recipe(capsys: Any) -> None:
    """Both --help surfaces carry the command list and the certificate
    recipe verbatim, not wrapped."""
    assert main(["--help"]) == 0
    out = capsys.readouterr().out
    for command in ("run", "generate-log-config", "generate-capabilities"):
        assert command in out
    assert "secp384r1" in out
    assert "subjectAltName=DNS:localhost,IP:127.0.0.1" in out
    assert main(["run", "--help"]) == 0
    out = capsys.readouterr().out
    assert "--protocol-version" in out
    assert "--log-config" in out
    assert "secp384r1" in out


async def test_build_config_strips_a_stray_leading_dashdash() -> None:
    """A leading `--` inside the agent command is old habit, not an agent."""
    config = build_config(("--", "opencode", "acp"))
    assert config.agent.argv == ("opencode", "acp")


async def test_generate_capabilities_writes_the_defaults(
    tmp_path: Path, capsys: Any
) -> None:
    """The generated file is the capability set the server advertises for
    the chosen protocol shape; it goes to FILE or to stdout."""
    target = tmp_path / "caps.json"
    assert main(["generate-capabilities", str(target)]) == 0
    assert json.loads(target.read_text()) == V2_DEFAULT_CAPABILITIES
    assert main(["generate-capabilities", "--protocol-version", "1", str(target)]) == 0
    assert json.loads(target.read_text()) == V1_DEFAULT_CLIENT_CAPABILITIES
    assert main(["generate-capabilities"]) == 0
    assert json.loads(capsys.readouterr().out) == V2_DEFAULT_CAPABILITIES
    assert default_capabilities(1) == V1_DEFAULT_CLIENT_CAPABILITIES
    # The file round-trips through --client-capabilities.
    config = parse(["run", "--client-capabilities", str(target), "--", "agent"])
    assert config.client_capabilities == V1_DEFAULT_CLIENT_CAPABILITIES
    assert main(["generate-capabilities", "--protocol-version", "3"]) == 2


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
            "run",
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


async def test_main_applies_a_log_config_file(tmp_path: Path) -> None:
    """run --log-config installs the generated file's setup: the server
    serves, the log carries the generated format, and the exit status is
    still the agent's."""
    log_config = tmp_path / "log.json"
    assert main(["generate-log-config", "--level", "info", str(log_config)]) == 0
    files = Files()
    env = agent_env(files, EXIT_AFTER=3)
    env["FAKE_AGENT_VERSION"] = "1"
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "acp_demux",
            "run",
            "--port",
            "0",
            "--protocol-version",
            "1",
            "--log-config",
            str(log_config),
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
    # The generated format (asctime name level message) is what served.
    assert re.search(
        r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d{3} acp_demux\.server INFO"
        " listening on ws://",
        result.stderr,
    ), result.stderr


async def test_python_dash_m_entry_point() -> None:
    """python -m acp_demux is the same command; no subcommand is a usage
    error (exit 2) and --help lists the commands and the recipe."""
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
    for command in ("run", "generate-log-config", "generate-capabilities"):
        assert command in result.stdout
    # The bottom of --help carries the self-signed certificate recipe.
    assert "secp384r1" in result.stdout
    assert "subjectAltName=DNS:localhost,IP:127.0.0.1" in result.stdout
    result = subprocess.run(
        [sys.executable, "-m", "acp_demux", "run", "--help"],
        capture_output=True,
        text=True,
        check=False,
        cwd=os.path.dirname(os.path.dirname(__file__)),
    )
    assert result.returncode == 0
    assert "--protocol-version" in result.stdout
    assert "--log-config" in result.stdout
    assert "secp384r1" in result.stdout
