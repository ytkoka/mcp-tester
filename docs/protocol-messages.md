# Protocol Messages

← [Back to README](../README.md)

After connecting (and during subsequent interactions), a **Protocol Messages** card appears at the bottom of the results area. It shows a cumulative, real-time history of every MCP JSON-RPC call made during the session — useful for debugging, auditing, and understanding exactly what an AI agent sends and receives.

## What is captured

| Phase | Messages captured |
|-------|-----------------|
| **Connection** | `initialize` request/response; `tools/list`, `resources/list`, `prompts/list` request/response (skipped when the server does not advertise the corresponding capability) |
| **Runtime** | `tools/call` request/response for each tool execution; `resources/read` request/response for each resource read; `prompts/get` request/response for each prompt render; error entries when a call fails |

## How to use

- Click **Protocol Messages** to expand the card (a badge shows the total message count)
- Each entry shows:
  - `→` (request) · `←` (response) · `✕` (error) direction label
  - The method name (`initialize`, `tools/call`, etc.)
  - Elapsed milliseconds since the connection was established
- Click any entry to expand it and view the full JSON payload
- The history is cleared automatically on every new **Connect & Fetch Tools** click

## Limits

| Limit | Value |
|-------|-------|
| Max messages stored | 200 — oldest entries are dropped when the cap is reached |
| Max payload displayed | 5 000 characters per message — longer payloads are truncated with a note showing how many characters were cut |
| Scope | Current browser tab only — cleared on reconnect |

> **Note:** The `initialize` request body is reconstructed from MCP SDK constants (`LATEST_PROTOCOL_VERSION`, `DEFAULT_CLIENT_INFO`) and may not exactly match the wire-level bytes sent by the SDK. The `capabilities` field in particular shows a placeholder — actual capability negotiation depends on internal SDK callbacks that are not directly observable.

## Timing breakdown

Click **▶ Timing breakdown** to expand a per-phase waterfall chart showing where time was spent:

| Phase | What it measures |
|-------|-----------------|
| `transport_connect` | Time to enter the transport context (TCP setup for SSE; near-zero for streamable HTTP which connects lazily) |
| `initialize` | MCP `initialize` handshake — includes the actual TCP connection for streamable HTTP |
| `list_tools` | Time to call `tools/list` and receive all tool definitions |
| `list_resources` | Time to call `resources/list` (shown only if server advertises resources capability) |
| `list_prompts` | Time to call `prompts/list` (shown only if server advertises prompts capability) |
| `network_overhead` | Roundtrip minus MCP fetch — browser↔backend network time |

Each bar is scaled relative to the longest phase. The percentage column shows each phase's share of the total roundtrip.
