"""The command line: click commands building a :class:`ServerConfig`.

`acp-demux run [options] -- AGENT-COMMAND [ARGS...]` hosts one agent behind
many WebSocket clients. The other two commands write the JSON files the
server accepts as configuration, so a customized copy of either default is
one edit away: `generate-log-config` writes the logging setup `run` installs
(`--log-config`), and `generate-capabilities` writes the client capabilities
the server advertises (`--client-capabilities`).

The security-relevant flags (`--key-file`, `--allow-origin`, `--tls-*`,
`--insecure`) map straight onto the config, and the process exit status is
part of the contract: 0 on a requested shutdown, the agent's status (or 1)
when the agent died, 2 for usage or start-up errors.

The shared key is never accepted as a `--key VALUE` flag, because command
lines show up in `ps`; it comes from `--key-file` or the environment variable
`ACP_DEMUX_KEY`.
"""

from __future__ import annotations

import asyncio
import json
import logging
import logging.config
import os
import ssl
import sys
from typing import Any, Mapping, Sequence, cast

import click

from acp_demux.auth import NoAuth, SharedKeyAuth
from acp_demux.config import AgentCommand, Limits, ServerConfig
from acp_demux.errors import StartupError
from acp_demux.handshake import (
    V1_DEFAULT_CLIENT_CAPABILITIES,
    V2_DEFAULT_CAPABILITIES,
)
from acp_demux.server import run as server_run

__all__ = [
    "build_config",
    "cli",
    "default_capabilities",
    "default_log_config",
    "main",
]

KEY_ENV = "ACP_DEMUX_KEY"

#: The levels `--log-level` and `generate-log-config --level` accept; the
#: root level name written into the generated file is the upper-case form.
LOG_LEVELS = ("debug", "info", "warning", "error")

#: The bottom of --help: what an operator copy-pastes to make a key.pem and
#: cert.pem for --tls-cert/--tls-key. P-384 and under a year, because browsers
#: reject longer-validity and P-256 certificates; the SANs are what a
#: localhost server needs.
HELP_EPILOG = r"""The agent command and its arguments follow a double dash,
e.g. acp-demux run --port 4097 -- opencode acp

A self-signed certificate for --tls-cert/--tls-key (the browser
asks you to accept it once, per host and port):
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 \
        -nodes -days 365 -keyout key.pem -out cert.pem -subj /CN=localhost \
        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
"""

_CONTEXT_SETTINGS = {"help_option_names": ["-h", "--help"]}


def default_log_config(level: str = "info") -> dict[str, Any]:
    """The logging setup `run` installs when no `--log-config` is given,
    as a `logging.config.dictConfig` dict; `generate-log-config` writes this
    same dict as JSON. `level` is one of :data:`LOG_LEVELS`."""
    return {
        "version": 1,
        # An explicit False keeps loggers that already exist (a library's,
        # a test's), where dictConfig's default would silence them.
        "disable_existing_loggers": False,
        "formatters": {
            "standard": {"format": "%(asctime)s %(name)s %(levelname)s %(message)s"},
        },
        "handlers": {
            "stderr": {
                "class": "logging.StreamHandler",
                "formatter": "standard",
                "stream": "ext://sys.stderr",
            },
        },
        "root": {"level": level.upper(), "handlers": ["stderr"]},
    }


def default_capabilities(protocol_version: int) -> dict[str, Any]:
    """The client capabilities the server advertises by default when
    `--client-capabilities` is absent, for this protocol version;
    :mod:`acp_demux.handshake` owns the sets."""
    if protocol_version == 1:
        return V1_DEFAULT_CLIENT_CAPABILITIES
    return V2_DEFAULT_CAPABILITIES


class _RawEpilogGroup(click.Group):
    """A group whose epilog keeps its line breaks: the certificate recipe
    is copy-paste for a shell, not prose to wrap."""

    def format_epilog(self, ctx: click.Context, formatter: click.HelpFormatter) -> None:
        if self.epilog:
            formatter.write("\n" + self.epilog)


class _RawEpilogCommand(click.Command):
    """The same, for a command's --help."""

    def format_epilog(self, ctx: click.Context, formatter: click.HelpFormatter) -> None:
        if self.epilog:
            formatter.write("\n" + self.epilog)


@click.group(
    cls=_RawEpilogGroup,
    no_args_is_help=False,
    epilog=HELP_EPILOG,
    context_settings=_CONTEXT_SETTINGS,
)
def cli() -> None:
    """Host one long-lived ACP agent process behind many WebSocket clients."""


@cli.command(
    cls=_RawEpilogCommand, epilog=HELP_EPILOG, context_settings=_CONTEXT_SETTINGS
)
@click.option("--host", default="127.0.0.1", show_default=True, help="bind address")
@click.option("--port", type=int, default=4097, show_default=True, help="listen port")
@click.option(
    "--path",
    default="/",
    show_default=True,
    help="WebSocket path; tickets at PATH/ticket",
)
@click.option("--tls-cert", metavar="FILE", help="serve wss with this certificate")
@click.option("--tls-key", metavar="FILE", help="the certificate's private key")
@click.option(
    "--key-file",
    metavar="FILE",
    help="require this shared key (HTTP Basic password; needs --tls-cert/--tls-key)",
)
@click.option(
    "--key-user",
    metavar="NAME",
    help="also require this HTTP Basic username (default: any)",
)
@click.option("--no-tickets", is_flag=True, help="disable the POST /ticket endpoint")
@click.option(
    "--allow-origin",
    metavar="ORIGIN",
    multiple=True,
    help="allowed browser origin (repeatable; replaces the default list,"
    " '*' disables the check)",
)
@click.option(
    "--insecure",
    is_flag=True,
    help="allow a non-loopback bind without TLS and authentication",
)
@click.option(
    "--protocol-version",
    type=click.IntRange(1, 2),
    help="pin the protocol version (default: probe v2, then v1)",
)
@click.option(
    "--client-capabilities",
    metavar="FILE",
    help="JSON file replacing the client capabilities advertised to the agent"
    " (write the default: acp-demux generate-capabilities)",
)
@click.option(
    "--log-config",
    metavar="FILE",
    help="JSON logging configuration, in Python's dictConfig schema"
    " (write the default: acp-demux generate-log-config); replaces --log-level",
)
@click.option(
    "--log-level",
    type=click.Choice(LOG_LEVELS),
    default="info",
    show_default=True,
    help="root log level, when no --log-config is given",
)
@click.option(
    "--max-message-size",
    type=int,
    default=32 << 20,
    show_default=True,
    metavar="BYTES",
    help="largest frame accepted from a client",
)
@click.option(
    "--max-connections", type=int, default=64, show_default=True, help="at most"
)
@click.option(
    "--ping-interval",
    type=float,
    default=20,
    show_default=True,
    metavar="SECONDS",
    help="websocket ping/pong liveness interval",
)
@click.option(
    "--shutdown-grace",
    type=float,
    default=5,
    show_default=True,
    metavar="SECONDS",
    help="grace before the agent's process group is signalled again",
)
@click.option("--cwd", metavar="DIR", help="working directory for the agent")
@click.argument("agent_command", nargs=-1, metavar="[--] AGENT-COMMAND [ARGS...]")
def run(
    agent_command: tuple[str, ...],
    host: str,
    port: int,
    path: str,
    tls_cert: str | None,
    tls_key: str | None,
    key_file: str | None,
    key_user: str | None,
    no_tickets: bool,
    allow_origin: tuple[str, ...],
    insecure: bool,
    protocol_version: int | None,
    client_capabilities: str | None,
    log_config: str | None,
    log_level: str,
    max_message_size: int,
    max_connections: int,
    ping_interval: float,
    shutdown_grace: float,
    cwd: str | None,
) -> int:
    """Serve one agent until SIGINT/SIGTERM (exit 0) or the agent dies
    (exit the agent's status, or 1). The agent command follows a double
    dash, e.g. `acp-demux run --port 4097 -- opencode acp`."""
    try:
        config = build_config(
            agent_command=agent_command,
            host=host,
            port=port,
            path=path,
            tls_cert=tls_cert,
            tls_key=tls_key,
            key_file=key_file,
            key_user=key_user,
            no_tickets=no_tickets,
            allow_origin=allow_origin,
            insecure=insecure,
            protocol_version=protocol_version,
            client_capabilities=client_capabilities,
            max_message_size=max_message_size,
            max_connections=max_connections,
            ping_interval=ping_interval,
            shutdown_grace=shutdown_grace,
            cwd=cwd,
        )
    except (StartupError, OSError, ValueError) as exc:
        print(f"acp-demux: {exc}", file=sys.stderr)
        return 2
    try:
        _configure_logging(log_config, log_level)
    except (StartupError, OSError, ValueError) as exc:
        print(f"acp-demux: {exc}", file=sys.stderr)
        return 2
    try:
        return asyncio.run(server_run(config))
    except StartupError as exc:
        print(f"acp-demux: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:  # pragma: no cover (the signal handlers catch it first)
        return 0


@cli.command()
@click.option(
    "--level",
    type=click.Choice(LOG_LEVELS),
    default="info",
    show_default=True,
    help="the root log level written into the file",
)
@click.argument("file", required=False)
def generate_log_config(level: str, file: str | None) -> int:
    """Write the default logging configuration as a dictConfig JSON file;
    edit it and pass it back through `run --log-config`. With no FILE, print
    it to stdout."""
    try:
        _write_json(default_log_config(level), file)
    except OSError as exc:
        print(f"acp-demux: {exc}", file=sys.stderr)
        return 2
    return 0


@cli.command()
@click.option(
    "--protocol-version",
    type=click.IntRange(1, 2),
    default=2,
    show_default=True,
    help="the protocol shape the capabilities are for",
)
@click.argument("file", required=False)
def generate_capabilities(protocol_version: int, file: str | None) -> int:
    """Write the default client capabilities as a JSON file; edit it and
    pass it back through `run --client-capabilities`. With no FILE, print it
    to stdout."""
    try:
        _write_json(default_capabilities(protocol_version), file)
    except OSError as exc:
        print(f"acp-demux: {exc}", file=sys.stderr)
        return 2
    return 0


def build_config(
    agent_command: Sequence[str],
    host: str = "127.0.0.1",
    port: int = 4097,
    path: str = "/",
    tls_cert: str | None = None,
    tls_key: str | None = None,
    key_file: str | None = None,
    key_user: str | None = None,
    no_tickets: bool = False,
    allow_origin: Sequence[str] = (),
    insecure: bool = False,
    protocol_version: int | None = None,
    client_capabilities: str | None = None,
    max_message_size: int = 32 << 20,
    max_connections: int = 64,
    ping_interval: float = 20.0,
    shutdown_grace: float = 5.0,
    cwd: str | None = None,
) -> ServerConfig:
    """Turn the `run` command's parameters into a ServerConfig; the CLI's
    only step before serving. `agent_command` may keep a leading `--`
    (click strips the one it parses, and a stray one is old habit)."""
    argv = list(agent_command)
    if argv and argv[0] == "--":
        argv = argv[1:]
    if not argv:
        raise StartupError(
            "no agent command given; it follows a double dash, e.g. -- opencode acp"
        )
    key: str | None = None
    if key_file is not None:
        with open(key_file, "r", encoding="utf-8") as handle:
            key = handle.read().strip()
    if key is None:
        key = os.environ.get(KEY_ENV) or None
    authenticator = SharedKeyAuth(key, key_user) if key else NoAuth()
    ssl_context: ssl.SSLContext | None = None
    if (tls_cert is None) != (tls_key is None):
        raise StartupError("--tls-cert and --tls-key go together")
    if tls_cert is not None and tls_key is not None:
        ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        try:
            ssl_context.load_cert_chain(tls_cert, tls_key)
        except (ssl.SSLError, OSError) as exc:
            raise StartupError(f"cannot load TLS certificate: {exc}") from exc
    capabilities: dict[str, Any] | None = None
    if client_capabilities is not None:
        with open(client_capabilities, "r", encoding="utf-8") as handle:
            loaded = json.load(handle)
        if not isinstance(loaded, dict):
            raise StartupError("--client-capabilities must be a JSON object")
        capabilities = cast("dict[str, Any]", loaded)
    return ServerConfig(
        agent=AgentCommand(tuple(argv), cwd=cwd),
        host=host,
        port=port,
        path=path,
        ssl=ssl_context,
        authenticator=authenticator,
        allowed_origins=tuple(allow_origin) if allow_origin else None,
        limits=Limits(
            max_message_size=max_message_size,
            max_connections=max_connections,
            ping_interval=ping_interval,
            shutdown_grace=shutdown_grace,
        ),
        client_capabilities=capabilities,
        protocol_version=protocol_version,
        tickets=not no_tickets,
        insecure=insecure,
    )


def _configure_logging(log_config: str | None, log_level: str) -> None:
    """Install the file's dictConfig, or the built-in one at `log_level`
    when no file is given."""
    if log_config is None:
        logging.config.dictConfig(default_log_config(log_level))
        return
    with open(log_config, "r", encoding="utf-8") as handle:
        spec = json.load(handle)
    if not isinstance(spec, dict):
        raise StartupError("--log-config must be a JSON object")
    try:
        logging.config.dictConfig(cast("dict[str, Any]", spec))
    except ValueError as exc:
        raise StartupError(f"cannot apply --log-config: {exc}") from exc


def _write_json(payload: Mapping[str, Any], file: str | None) -> None:
    """Write `payload` as indented JSON to `file`, or to stdout when
    `file` is absent."""
    text = json.dumps(payload, indent=2) + "\n"
    if file is None:
        sys.stdout.write(text)
        return
    with open(file, "w", encoding="utf-8") as handle:
        handle.write(text)


def main(argv: Sequence[str] | None = None) -> int:
    """The console-script entry point; see the module docstring for the
    contract on exit statuses."""
    try:
        result = cli.main(
            args=None if argv is None else list(argv),
            prog_name="acp-demux",
            standalone_mode=False,
        )
    except click.ClickException as exc:
        exc.show()
        return exc.exit_code
    except click.Abort:  # pragma: no cover (Ctrl-C before run() installs its handlers)
        # SIGINT is the graceful stop, which is exit 0 as well.
        return 0
    return result if isinstance(result, int) else 0
