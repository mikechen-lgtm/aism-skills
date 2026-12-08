# AISM over MCP

Endpoint: `<AISM_BASE_URL>/mcp`, Streamable HTTP, header `Authorization: Bearer <token>`. Example client entry
(Claude Code format):

```json
{"mcpServers": {"aism": {"type": "http", "url": "https://aism.example.com:8443/mcp",
  "headers": {"Authorization": "Bearer ${AISM_TOKEN}"}}}}
```

Clients written in Node.js need `NODE_EXTRA_CA_CERTS=<path>/aism-ca.crt` to trust a private CA.

Each component states two things in its contract: **who uses it** (`audience`: `employee`, `customer` or `partner`)
and **what its AI does** besides the conversation (`functions`: any of `knowledge`, `files`, `systems`). A
refund-capable customer bot is `customer` + `systems`. MCP has one tool for the conversation and one per function;
every checkpoint is in exactly one tool. Each tool takes `action` plus that action's fields and calls the same API
function as `/v2/check`, so results are identical. A key sees `aism_chat` and the tools of the functions its
projects' components chose (none chosen: every tool). `isError` is true when `decision` is `ERROR`.

| Tool | Checkpoints | Actions |
|---|---|---|
| `aism_chat` (every component) | user messages, AI replies (also cached, regenerated, or from an external model) | `check_message` (with `context`; `destination` only when this text goes to another model than the session's), `check_reply` |
| `aism_knowledge_base` (`knowledge`) | retrieved passages, documents before indexing | `check_passage` (with `document_id`, `document_access`), `scan_documents` |
| `aism_files` (`files`) | files before OCR／ASR, a vendor or a model | `scan` (upload first over HTTP `/v2/files/upload`; read the result with `aism_query`) |
| `aism_systems` (`systems`) | tool calls, tool results, tool definitions, transactions | `check_tool_call` (with `approval_id`, `call_id`), `check_tool_result` (with `call_id`, `tool_id`), `scan_tool_definitions`, `approval_status` |
| Shared | | `aism_open_session` (with `model`, `title`), `aism_report_outcome`, `aism_status`, `aism_query`, `aism_load` |

The program declares the model it calls in `aism_open_session` (`model`, a name from the project's data
destinations; the `aism-guard` skill finds it in the code), and everything the session puts into the model is
judged against it. `check_passage` and `check_tool_result` accept `destination` too.

Some components are **protected**: a failed, timed-out or unfinished check never lets you continue, even when the
project is in observe mode (results say `protected: true`). Which ones depends on the component's audience and
functions and on where its text goes; the portal shows it per component. Loosening what a component declares needs
a person's approval.

Management keys use `aism_read`, `aism_apply` and `aism_propose` (see the `aism-platform` skill).

The decision rule never changes: continue only when `may_continue` is true.
