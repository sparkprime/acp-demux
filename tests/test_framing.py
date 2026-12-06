"""Frame-level rules (DESIGN 5.3, 6): what the server answers itself.

Bad frames never reach the agent and never break the connection: each gets
its JSON-RPC error (with a null id, since the sender's id is untrustworthy)
and the socket stays usable. Binary frames are the one exception — there is
no text to answer, so the socket closes with 1003.
"""

from __future__ import annotations

import json

import pytest
from harness import Files, connect, initialize, make_config, recv_json, started

pytestmark = pytest.mark.asyncio


async def test_invalid_json_gets_parse_error() -> None:
    """Not valid JSON: -32700 with a null id."""
    files = Files()
    async with started(make_config(files, protocol_version=1), files) as handle:
        async with connect(handle.ws_url) as ws:
            await ws.send("this is not json")
            message = await recv_json(ws)
            assert message["error"]["code"] == -32700
            assert message["id"] is None
            # The socket survives.
            await initialize(ws)


async def test_batch_is_refused() -> None:
    """A JSON array is a batch, which ACP does not use: -32600, nothing
    processed."""
    files = Files()
    async with started(make_config(files, protocol_version=1), files) as handle:
        async with connect(handle.ws_url) as ws:
            await ws.send(
                json.dumps([{"jsonrpc": "2.0", "id": 1, "method": "initialize"}])
            )
            message = await recv_json(ws)
            assert message["error"]["code"] == -32600
            assert message["id"] is None
            # The agent saw only the server's own initialize, never the batch.
            assert len(handle.agent_log()) == 1
            assert "initialize" in handle.agent_log()[0]


async def test_bad_shapes_are_refused() -> None:
    """A number, a bare string, a wrong jsonrpc version, a non-object
    method, a method with a null id, a non-object params: all -32600."""
    files = Files()
    async with started(make_config(files, protocol_version=1), files) as handle:
        async with connect(handle.ws_url) as ws:
            for bad in [
                "42",
                '"a string"',
                json.dumps({"jsonrpc": "1.0", "id": 1, "method": "x"}),
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": 5}),
                json.dumps({"jsonrpc": "2.0", "id": None, "method": "x"}),
                json.dumps(
                    {"jsonrpc": "2.0", "id": 1, "method": "x", "params": [1, 2]}
                ),
                json.dumps({"jsonrpc": "2.0", "id": True, "method": "x"}),
            ]:
                await ws.send(bad)
                message = await recv_json(ws)
                assert message["error"]["code"] == -32600, bad
                assert message["id"] is None
            # Only the server's own initialize reached the agent.
            assert len(handle.agent_log()) == 1
            assert "initialize" in handle.agent_log()[0]


async def test_binary_frame_closes_with_1003() -> None:
    """ACP rides on text frames only; a binary frame closes the socket."""
    files = Files()
    async with started(make_config(files, protocol_version=1), files) as handle:
        async with connect(handle.ws_url) as ws:
            await initialize(ws)
            await ws.send(b"\x00\x01")
            with pytest.raises(Exception):
                await recv_json(ws)
            assert ws.close_code == 1003
