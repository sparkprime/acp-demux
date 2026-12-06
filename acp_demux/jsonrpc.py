"""JSON-RPC 2.0 message shapes, at the level the router needs.

ACP carries one JSON-RPC message per WebSocket text frame on the wire and one
per line on the agent's stdio. This module knows nothing about ACP methods or
sockets; it turns raw text into one of four kinds (:class:`Request`,
:class:`Notification`, :class:`Response`, :class:`BadMessage`) and builds
messages back. `parse` validates exactly as much as routing requires (see
:mod:`acp_demux.multiplexer`): invalid JSON, batches and messages without
a valid shape become :class:`BadMessage`, answered with the JSON-RPC error the
wire shape dictates, and nothing more is done with them.

Ids are the raw JSON value, an `int` or a `str`; `id: null` on a request is
invalid, and a response's id may be `None` (unroutable, so it is dropped).
Because one stdio stream carries ids chosen by both sides independently,
:class:`RequestKey` distinguishes an int id from a str id with the same
characters.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Mapping

# Raw JSON is untyped by nature; parse() hands out explicit types after it.
# pyright: reportUnknownVariableType=false, reportUnknownArgumentType=false
# pyright: reportUnknownMemberType=false


__all__ = [
    "BadMessage",
    "INVALID_REQUEST",
    "INVALID_PARAMS",
    "METHOD_NOT_FOUND",
    "PARSE_ERROR",
    "SESSION_NOT_ACTIVE",
    "UNSUPPORTED_PROTOCOL_VERSION",
    "JsonRpcError",
    "Message",
    "Notification",
    "Request",
    "RequestKey",
    "Response",
    "dumps",
    "error_text",
    "json_loads",
    "parse",
    "request_key",
    "result_text",
]

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
# ACP v2 reserves these server errors: -32002 answers a session-scoped request
# for a session that is not active on the connection, -32022 a protocol version
# the agent does not speak.
SESSION_NOT_ACTIVE = -32002
UNSUPPORTED_PROTOCOL_VERSION = -32022


@dataclass(frozen=True, slots=True)
class BadMessage:
    """Text that is not a valid message; `code` and `message` answer it.

    The response uses `id: null`, because the sender's id is either absent or
    untrustworthy.
    """

    code: int
    message: str


@dataclass(frozen=True, slots=True)
class Request:
    """A message with a method and an id, from either side."""

    method: str
    params: Mapping[str, Any]
    id: int | str
    obj: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class Notification:
    """A message with a method and no id, from either side."""

    method: str
    params: Mapping[str, Any]
    obj: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class JsonRpcError:
    """The `error` member of a response."""

    code: int
    message: str
    data: Any = None


@dataclass(frozen=True, slots=True)
class Response:
    """A response to a request, from either side. `id` may be `None`, which
    no pending request can match, so the router drops it."""

    id: int | str | None
    result: Any = None
    error: JsonRpcError | None = None
    obj: Mapping[str, Any] = field(default_factory=dict[str, Any])


Message = Request | Notification | Response | BadMessage


@dataclass(frozen=True, slots=True)
class RequestKey:
    """An id with its JSON type, so int `1` and str `"1"` differ.

    Agent-initiated requests keep the agent's own id on their way to clients
    and back; the pending-request table is keyed by these.
    """

    kind: str  # "int" or "str"
    value: int | str


def request_key(msg_id: int | str) -> RequestKey:
    """Build the table key for a non-null id."""
    if isinstance(msg_id, int):
        return RequestKey("int", msg_id)
    return RequestKey("str", msg_id)


def _valid_id(value: Any) -> bool:
    # `True` is an `int` to Python, but not a valid JSON-RPC id.
    return (isinstance(value, int) and not isinstance(value, bool)) or isinstance(
        value, str
    )


def parse(text: str) -> Message:
    """Classify one frame or line. Never raises; bad input is BadMessage."""
    try:
        value = json_loads(text)
    except ValueError:
        return BadMessage(PARSE_ERROR, "Parse error")
    if not isinstance(value, dict):
        # Covers batches (JSON arrays), which ACP does not use.
        return BadMessage(INVALID_REQUEST, "Invalid request")
    if "jsonrpc" in value and value["jsonrpc"] != "2.0":
        return BadMessage(INVALID_REQUEST, "Invalid request")
    if "method" in value:
        method = value["method"]
        if not isinstance(method, str):
            return BadMessage(INVALID_REQUEST, "Invalid request")
        params = value.get("params", {})
        if not isinstance(params, dict):
            return BadMessage(INVALID_REQUEST, "Invalid request")
        if "id" in value:
            if not _valid_id(value["id"]):
                # Includes `id: null` on a request, which JSON-RPC forbids
                # and the server answers with -32600.
                return BadMessage(INVALID_REQUEST, "Invalid request")
            return Request(method, params, value["id"], value)
        return Notification(method, params, value)
    if (
        "id" in value
        and _valid_id(value["id"])
        and ("result" in value) != ("error" in value)
    ):
        error = None
        if "error" in value:
            raw = value["error"]
            if not isinstance(raw, dict) or not isinstance(raw.get("code"), int):
                return BadMessage(INVALID_REQUEST, "Invalid request")
            error = JsonRpcError(
                raw["code"], str(raw.get("message", "")), raw.get("data")
            )
        return Response(value["id"], value.get("result"), error, value)
    return BadMessage(INVALID_REQUEST, "Invalid request")


def dumps(obj: Any) -> str:
    """Serialize a message for the wire or the agent's stdin."""
    return json.dumps(obj, separators=(",", ":"))


def error_text(
    msg_id: int | str | None, code: int, message: str, data: Any = None
) -> str:
    """Build an error response; `msg_id` is `None` when the sender is unknown."""
    error: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return dumps({"jsonrpc": "2.0", "id": msg_id, "error": error})


def result_text(msg_id: int | str | None, result: Any) -> str:
    """Build a success response."""
    return dumps({"jsonrpc": "2.0", "id": msg_id, "result": result})


def json_loads(text: str) -> Any:
    """Parse JSON text; raises ValueError on bad input."""
    return json.loads(text)
