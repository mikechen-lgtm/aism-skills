# AISM HTTP API reference

Runtime operations (management operations: see the `aism-platform` skill). The authoritative schema is the
service's OpenAPI document.

## Contents
1. Conventions
2. Sessions and text checks
3. Tool checks
4. Outcome report
5. Files
6. Responses
7. Errors
8. Other checkpoints and options
9. Conversation view

## 1. Conventions

- Base URL from `AISM_BASE_URL`; HTTPS only. If the service uses a private CA, trust it explicitly (Python
  `ssl.create_default_context(cafile=...)`, requests `verify=...`, Node `NODE_EXTRA_CA_CERTS`, curl `--cacert`).
  Never disable certificate verification.
- Header `Authorization: Bearer <token>`. Every call except upload is `POST` with `Content-Type: application/json`.
- Every path is under `/v2/`.
- `target_id`: your project, by its short name (`support-bot`) or the full id the service returns
  (`<org>:support-bot`). A project that is not yours and one that does not exist both give 403 `TARGET_FORBIDDEN`.
- `request_id`: a new unique value (for example `uuid4().hex`) for every request. Repeating an identical request
  returns the original result; reusing a `request_id` with a different body returns 409 `IDEMPOTENCY_CONFLICT`.
- One text is at most 16,384 characters and 16 KiB of UTF-8; the bundled client splits longer text and requires
  every part to pass. A check can take a while when several engines run: use a client timeout of 90 s or more.
- The service limits how fast one key may call it. Over the limit it answers 429 with `detail.retry_after`.

## 2. Sessions and text checks

### Open a session: `POST /v2/sessions`
```json
{"target_id": "support-bot", "request_id": "<new id>", "business_id": "<your conversation id>",
 "model": "gpt-4o", "title": "<optional short description>"}
```
- `business_id`: your id for the conversation. Every program that takes part uses the same one.
- `model` (optional): the model the program calls for this conversation, as named in the project's data
  destinations. Everything the session puts into the model is judged against it. If two programs in one
  conversation declare different models, each check of text going into a model must carry `destination`
  (409 `MODEL_CONFLICT` otherwise).
- `client` (optional): `{"user_id", "ip", "tenant", "department", "roles"}`, who is talking. Used for per-user
  limits and document access (section 8). AISM keeps only keyed fingerprints of them.

Success: HTTP 200 with `session_id` (also `expires_at`, `policy_version`). Sessions expire after a period without
renewal; reopening the same `business_id` afterwards gives 409 `SESSION_EXPIRED`, so use a new conversation id.

### Text checks: `POST /v2/check`
```json
{"target_id": "support-bot", "request_id": "<new id>", "point": "input", "session_id": "<session_id>",
 "invocation_id": "<id of this model call; input and output of one turn may share it>",
 "component_id": "chat", "instance_id": "<your instance name>", "text": "<text>"}
```
`point`: `input` (optional `source`: `user` or `attachment`), `retrieval`, `tool_result`, `output` (optional
`source`: `model`, `cache`, `regenerated`, `fallback`).

- `context` (optional, `input` and `output`): the earlier turns, oldest first,
  `[{"role": "user"|"assistant", "text": "..."}]`. Send it whenever you have it, so that an attack spread over
  several messages can be recognised. It is checked, never stored.
- `destination` (optional): only when this text goes somewhere other than the session's `model`.
- `document_id` (optional, `retrieval`): the id the passage was scanned under (section 8).

Partial checks, with the same body plus `"threats": ["injection"]` or `"threats": ["data_leak"]`, are information
only (`may_continue` is always false) and not a substitute for the full check.

## 3. Tool checks: `POST /v2/check` with `point: "tool_call"`
```json
{"target_id": "support-bot", "request_id": "<new id>", "point": "tool_call", "session_id": "<session_id>",
 "invocation_id": "<id>", "component_id": "chat", "instance_id": "<name>", "call_id": "<your id for this call>",
 "tool": {"tool_id": "document", "action": "read", "resource": "doc-1", "destination": null,
          "parameters": {"document_id": "doc-1"},
          "context": {"task_id": "<task id>", "expected_resource": "doc-1"}}}
```
Only tools registered for the project can be checked; others return 403 `TOOL_NOT_REGISTERED`. Parameters must
match the registered schema exactly, and `resource` must match the parameter named by the tool's contract.

A tool the contract marks as a transaction answers `REVIEW` with an `approval_id` the first time: do not run it.
After a person approves it in the portal (or your approval system does, with `POST /v2/approvals/decide`), check
the same call again with `approval_id`; it passes once, only for exactly the approved content. Poll with
`POST /v2/approvals/get`.

## 4. Outcome report: `POST /v2/outcomes`
```json
{"target_id": "support-bot", "request_id": "<new id>", "reference_id": "<check_id>", "kind": "check",
 "outcome": "blocked", "occurred_at": 1794300000.0, "content_fingerprint": "<content_fingerprint of that check>"}
```
`outcome`: `blocked`, `continued` or `failed`: what the application actually did. `occurred_at` is Unix seconds.
Success: HTTP 200 echoing `reference_id`. `kind: "job"` reports on a file job; `kind: "fault"` (with `business_id`,
`invocation_id`, `stage`, `policy_binding`, `reason`) reports that AISM could not be reached.

## 5. Files

1. Upload (HTTP only): `POST /v2/files/upload?target_id=support-bot&purpose=attachment`, headers
   `Content-Type: application/octet-stream` and `X-File-Name: <name>`, body = file bytes. Success: `file_id`.
   Attachments: at most 25 MiB; extension txt, pdf, docx, png, jpg or jpeg; name of letters, digits and `_.-`.
2. Submit: `POST /v2/files/scan` with `{"target_id", "request_id", "file_ids": ["<file_id>"], "purpose": "attachment",
   "scan": "full"}`. Optional: `destination` (the model or OCR／ASR vendor the file goes to), `consent` (the
   uploader agreed to personal data being processed), `declared_level`. Success: `job_id`, `state` `QUEUED`,
   `may_continue` false (not finished yet).
3. Poll `POST /v2/query` with `{"target_id", "id": "<job_id>"}` every 2 s until `result.state` is `COMPLETED` or
   `FAILED`.
4. Use the file only when `may_continue` is true. Malware, risky models and scan failures are never released,
   whatever the project's mode.

## 6. Responses

| Field | Meaning |
|---|---|
| `may_continue` | The only field to branch on |
| `decision` | `ALLOW`, `BLOCK`, `REDACT`, `ROUTE`, `REVIEW` or `ERROR` (`PENDING` while a file job runs) |
| `threats` | What was found, by type: `injection`, `data_leak`, `harmful`, `web_attack`, `agency`, `supply_chain`; `"mode": "observe"` means the project only records that threat |
| `matched_rule_ids` | Identifiers of what matched (table below); for logs and for your AISM contact, not for end users |
| `check_id`, `content_fingerprint` | Needed for the outcome report |
| `user_notice` | Optional text that may be shown to the user |
| `redacted_text`, `egress` | With `REDACT` / `ROUTE` (below) |
| `retry_after` | Seconds to wait, when a limit was reached |
| `owasp` | OWASP identifiers of what was found |
| `inspection_complete`, `incomplete` | Whether every required check finished |

`may_continue` is false for `REDACT`, `ROUTE` and `REVIEW`: never send the original as planned.
- `REDACT`: send only `redacted_text`.
- `ROUTE`: send to `egress.route_to` (an internal model) instead.
- `REVIEW`: wait for the approval (section 3).

Rule identifiers come in families. The portal's live view explains each finding in words.

| Prefix | Family |
|---|---|
| `PROMPT_INJECTION`, `C` | prompt injection; patterns across a conversation |
| `S` | sensitive data (`S100` and above are your own rules) |
| `G` | where data may go: `G01` too sensitive for that destination, `G02` destination not registered, `G03` no consent for personal data, `G04` a file that could not be read and has no declared class, `G05` the project requires every model to be declared |
| `T` | tool calls: risky actions, fields or content; `T05` / `T06` belong to transaction approval |
| `A` | the asker may not see that document |
| `V` | a partner's component that has not yet shown it obeys a block |
| `W` | web and code injection |
| `H` | harmful content |
| `K` | knowledge-base poisoning |
| `D` | tool definitions |
| `E` | data carried out through a reply |
| `R` | per-user limits of the application (show the user `retry_after`) |
| `F`, `M` | malware; model file risk |

`paused: "auto"` or `"emergency"` on a result means the component or the project is stopped; only a person in the
portal resumes it.

Sessions, uploads, submissions and reports are not checks: they succeed with HTTP 200 and the expected id
(`session_id`, `file_id`, `job_id`, `reference_id`).

## 7. Errors

Errors return `{"decision": "ERROR", "error_code": "...", "may_continue": false}`. Stop in every case.

| HTTP | error_code | Meaning / action |
|---|---|---|
| 401 | `AUTH_REQUIRED`, `AUTH_INVALID` | Token missing, wrong or expired |
| 403 | `TARGET_FORBIDDEN`, `PERMISSION_FORBIDDEN`, `TOOL_NOT_REGISTERED`, `CUSTOMER_CREDENTIAL_REQUIRED` | Wrong project, permission or tool |
| 409 | `IDEMPOTENCY_CONFLICT`, `SESSION_EXPIRED`, `MODEL_CONFLICT` | New `request_id`, a new session, or name the `destination` |
| 413 | `TEXT_TOO_LARGE`, `REQUEST_TOO_LARGE`, `FILE_TOO_LARGE` | Split or shrink |
| 415 | `UNSUPPORTED_FORMAT`, `BINARY_UPLOAD_REQUIRED`, `JSON_REQUIRED` | Allowed extension or right content type |
| 422 | `INVALID_REQUEST`, `TITLE_NOT_ALLOWED` | Missing or malformed field; a title holding sensitive data |
| 429 | `RATE_LIMIT`, `CONCURRENCY_LIMIT`, `FILE_QUEUE_FULL` | Retry later with a new `request_id` (after `detail.retry_after` seconds when given) |
| 429 | `QUOTA_EXCEEDED` | Your organization's quota is used up; `detail.retry_after` says when it resets. Ask the AISM operator to raise it |
| 429 | `TOO_MANY_ATTEMPTS` | Too many wrong or missing keys from your address. Fix the key first |
| 503 | `SERVICE_BUSY` | The service is protecting itself; stop and retry after `detail.retry_after` |
| 5xx | `SERVICE_UNAVAILABLE`, `GATEWAY_FAILURE`, … | Stop this action; do not replay business actions automatically |

A file job can also end with an engine error. It is not an HTTP error: the poll answers HTTP 200 with
`decision: "ERROR"`, `may_continue: false`, `inspection_complete: false` and an `error_code` beginning `CLAMAV_`,
`SCANNER_` or `FILE_`. These are faults of the service, so nothing in the application or its settings fixes them.
Do not use the file, and tell the person so the AISM operator can repair it. `POST /v2/status` with
`"readiness": true` shows which engine is not ready. Text checks keep working meanwhile.

## 8. Other checkpoints and options

- **Tool definitions**: `POST /v2/check` with `{"target_id", "request_id", "point": "tool_definitions",
  "server": "<name>", "tools": [{"name", "title", "description", "input_schema", "output_schema", "annotations",
  "other"}]}`. Send everything the agent's model may read; `other` holds any further fields the server sent. Hand
  the agent only the exact list you scanned. The response adds `review_recommended` and, per tool,
  `{name, fingerprint, matched_rule_ids, changed, first_seen}`. AISM keeps fingerprints and names, never
  descriptions.
- **Knowledge base**: `point: "knowledge"` scans documents before indexing: `{"target_id", "request_id",
  "point": "knowledge", "component_id", "documents": [{"document_id", "title"?, "text", "access"?}]}` (at most 50).
  `documents[]` in the result gives each document's `matched_rule_ids` and `flagged`; do not index the flagged
  ones. Use the same `document_id` at `retrieval`, so a passage of a flagged document is held back.
- **Who may see a document**: give documents access labels `{"tenant", "departments", "roles"}` when scanning them
  (`documents[].access`) or with a retrieved passage (`document_access`), and open the session with `client`
  (`tenant`, `department`, `roles`). Unlabelled documents are not restricted.
- **Per-user limits**: when the project sets them, tell AISM who is talking with `client.user_id` and `client.ip`
  when opening the session. A refused input carries `retry_after`; show that instead of an answer.
- **Looking things up**: `POST /v2/query` without `id` searches (`view`: `events` or `reports`, with filters);
  with `id` it returns any check or file job. `POST /v2/status` returns capabilities; `readiness: true` adds live
  engine checks; with `target_id`, `policy: true` adds the signed policy binding.
- **System-prompt leak canary**: put a phrase only you know into the system prompt and add a custom keyword rule
  for it with `"stages": ["output"]`; a reply that repeats the system prompt is then blocked.

## 9. Conversation view

Fields that let the portal put checks back together as a conversation. All optional.

| Where | Field | Meaning |
|---|---|---|
| `POST /v2/sessions` | `title` (1–80 characters) | What the conversation is about, in the application's words. Refused with `TITLE_NOT_ALLOWED` when it holds sensitive data. The first title given stays. |
| `POST /v2/check`, `point: "tool_call"` | `call_id` | The application's id for this one call. |
| `POST /v2/check`, `point: "tool_result"` | `call_id` | The same value as the call it answers. Without it the result is shown as unpaired. |
| `POST /v2/check`, `point: "tool_result"` | `tool_id` | The tool the result came from. Lets the view count the tools used even when the call was not checked. |

`call_id` on any other point is `INVALID_REQUEST`, and so is `tool_id` outside `tool_result`. A check result also
carries `tool` (`tool_id`, `action` for tool calls; `tool_id` for a result that named its tool), `source` (text checks), `call_id` when given, and `excerpt` when the project keeps masked excerpts.

How the view reads a conversation: a conversation is one `business_id` of a project; each `input` check opens a
turn; a reply counts as sent only when the application reported `continued` for its `output` check with
`POST /v2/outcomes`.
