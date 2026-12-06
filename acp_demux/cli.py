"""The command line: argparse building a :class:`ServerConfig`, then `run`.

`acp-demux [options] -- AGENT-COMMAND [ARGS...]` replaces
``websocketd --port 4097 <agent>``: on loopback it needs no flags at all.
The security-relevant flags (`--key-file`, `--allow-origin`, `--tls-*`,
`--insecure`) map straight onto the config, and the process exit status is
part of the contract: 0 on a requested shutdown, the agent's status (or 1)
when the agent died, 2 for usage or start-up errors.

The shared key is never accepted as a `--key VALUE` flag, because command
lines show up in `ps`; it comes from `--key-file` or the environment variable
`ACP_DEMUX_KEY`.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import ssl
import sys
from typing import Any, Sequence, cast

from acp_demux.auth import NoAuth, SharedKeyAuth
from acp_demux.config import AgentCommand, Limits, ServerConfig
from acp_demux.errors import StartupError
from acp_demux.server import run

__all__ = ["build_config", "build_parser", "main"]

KEY_ENV = "ACP_DEMUX_KEY"

#: The bottom of --help: what an operator copy-pastes to make a key.pem and
#: cert.pem for --tls-cert/--tls-key. P-384 and under a year, because browsers
#: reject longer-validity and P-256 certificates; the SANs are what a
#: localhost server needs.
HELP_EPILOG = (
    "The agent command and its arguments follow a double dash,\n"
    "e.g. acp-demux --port 4097 -- opencode acp\n"
    "\n"
    "A self-signed certificate for --tls-cert/--tls-key (the browser\n"
    "asks you to accept it once, per host and port):\n"
    "    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 \\\n"
    "        -nodes -days 365 -keyout key.pem -out cert.pem -subj /CN=localhost \\\n"
    '        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"\n'
)


def build_parser() -> argparse.ArgumentParser:
    """The full command-line surface; every flag maps onto ServerConfig."""
    parser = argparse.ArgumentParser(
        prog="acp-demux",
        description="Host one long-lived ACP agent process behind many WebSocket clients.",
        epilog=HELP_EPILOG,
        # RawDescriptionHelpFormatter keeps the recipe's line breaks while
        # flag help still wraps: RawTextHelpFormatter would stop wrapping the
        # long flag help strings too.
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    net = parser.add_argument_group("network")
    net.add_argument(
        "--host", default="127.0.0.1", help="bind address (default: 127.0.0.1)"
    )
    net.add_argument(
        "--port", type=int, default=4097, help="listen port (default: 4097)"
    )
    net.add_argument(
        "--path",
        default="/",
        help="WebSocket path (default: /); tickets at PATH/ticket",
    )

    security = parser.add_argument_group("security")
    security.add_argument(
        "--tls-cert", metavar="FILE", help="serve wss with this certificate"
    )
    security.add_argument(
        "--tls-key", metavar="FILE", help="the certificate's private key"
    )
    security.add_argument(
        "--key-file",
        metavar="FILE",
        help="require this shared key (HTTP Basic password; needs --tls-cert/--tls-key)",
    )
    security.add_argument(
        "--key-user",
        metavar="NAME",
        help="also require this HTTP Basic username (default: any)",
    )
    security.add_argument(
        "--no-tickets", action="store_true", help="disable the POST /ticket endpoint"
    )
    security.add_argument(
        "--allow-origin",
        action="append",
        default=None,
        metavar="ORIGIN",
        help="allowed browser origin (repeatable; replaces the default list,"
        " '*' disables the check)",
    )
    security.add_argument(
        "--insecure",
        action="store_true",
        help="allow a non-loopback bind without TLS and authentication",
    )

    protocol = parser.add_argument_group("agent protocol")
    protocol.add_argument(
        "--protocol-version",
        type=int,
        choices=(1, 2),
        default=None,
        help="pin the protocol version (default: probe v2, then v1)",
    )
    protocol.add_argument(
        "--client-capabilities",
        metavar="FILE",
        help="JSON file replacing the client capabilities advertised to the agent",
    )

    tuning = parser.add_argument_group("limits")
    tuning.add_argument(
        "--max-message-size",
        type=int,
        default=32 << 20,
        metavar="BYTES",
        help="default: 33554432",
    )
    tuning.add_argument("--max-connections", type=int, default=64, help="default: 64")
    tuning.add_argument(
        "--ping-interval", type=float, default=20, metavar="SECONDS", help="default: 20"
    )
    tuning.add_argument(
        "--shutdown-grace", type=float, default=5, metavar="SECONDS", help="default: 5"
    )
    tuning.add_argument("--cwd", metavar="DIR", help="working directory for the agent")
    tuning.add_argument(
        "--log-level",
        default="info",
        choices=("debug", "info", "warning", "error"),
        help="default: info",
    )

    parser.add_argument(
        "agent",
        nargs=argparse.REMAINDER,
        metavar="-- AGENT-COMMAND [ARGS...]",
        help="the agent to run, e.g. -- opencode acp",
    )
    return parser


def build_config(args: argparse.Namespace) -> ServerConfig:
    """Turn parsed arguments into a ServerConfig (the CLI's only step)."""
    argv = list(args.agent)
    if argv and argv[0] == "--":
        argv = argv[1:]
    if not argv:
        raise StartupError(
            "no agent command given; it follows a double dash, e.g. -- opencode acp"
        )
    key: str | None = None
    if args.key_file is not None:
        with open(args.key_file, "r", encoding="utf-8") as handle:
            key = handle.read().strip()
    if key is None:
        key = os.environ.get(KEY_ENV) or None
    authenticator = SharedKeyAuth(key, args.key_user) if key else NoAuth()
    ssl_context: ssl.SSLContext | None = None
    if (args.tls_cert is None) != (args.tls_key is None):
        raise StartupError("--tls-cert and --tls-key go together")
    if args.tls_cert is not None and args.tls_key is not None:
        ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        try:
            ssl_context.load_cert_chain(args.tls_cert, args.tls_key)
        except (ssl.SSLError, OSError) as exc:
            raise StartupError(f"cannot load TLS certificate: {exc}") from exc
    capabilities: dict[str, Any] | None = None
    if args.client_capabilities is not None:
        with open(args.client_capabilities, "r", encoding="utf-8") as handle:
            loaded = json.load(handle)
        if not isinstance(loaded, dict):
            raise StartupError("--client-capabilities must be a JSON object")
        capabilities = cast("dict[str, Any]", loaded)
    return ServerConfig(
        agent=AgentCommand(tuple(argv), cwd=args.cwd),
        host=args.host,
        port=args.port,
        path=args.path,
        ssl=ssl_context,
        authenticator=authenticator,
        allowed_origins=(
            tuple(args.allow_origin) if args.allow_origin is not None else None
        ),
        limits=Limits(
            max_message_size=args.max_message_size,
            max_connections=args.max_connections,
            ping_interval=args.ping_interval,
            shutdown_grace=args.shutdown_grace,
        ),
        client_capabilities=capabilities,
        protocol_version=args.protocol_version,
        tickets=not args.no_tickets,
        insecure=args.insecure,
    )


def main(argv: Sequence[str] | None = None) -> int:
    """The console-script entry point; see the module docstring for the
    contract on exit statuses."""
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=args.log_level.upper(),
        format="%(asctime)s %(name)s %(levelname)s %(message)s",
    )
    try:
        config = build_config(args)
    except (StartupError, OSError, ValueError) as exc:
        print(f"acp-demux: {exc}", file=sys.stderr)
        return 2
    try:
        return asyncio.run(run(config))
    except StartupError as exc:
        print(f"acp-demux: {exc}", file=sys.stderr)
        return 2
    except (
        KeyboardInterrupt
    ):  # pragma: no cover (signal handlers usually catch it first)
        return 0
