# AISM project contract, rules and datasets

Contents: [Project contract](#project-contract) · [Components](#components) · [Tools](#tools) ·
[Sensitive rules](#sensitive-rules) · [Data destinations](#data-destinations) · [Datasets](#datasets) ·
[Evaluation results](#evaluation-results) · [Key permissions](#key-permissions) · [Knowledge base](#knowledge-base) ·
[MCP tools](#mcp-tools) · [Error codes](#error-codes)

## Names belong to your organization

Project and runtime identity names are your organization's own. Another organization may use the same names; you
never see theirs. AISM stores and returns them as `<org>:<name>` (for example `acme:support-bot`). You may pass
either the short name or the full id anywhere a project or identity is asked for (including `AISM_TARGET_ID`,
`project_ids` and tool `subjects`). Names may not contain `:` and are at most 80 characters.

## Project contract

What `project <id>` returns under `contract`, and what `publish` / `create-project --contract` take. Every field is
optional when creating; unknown fields are refused.

```json
{
  "environment": "development",
  "components": {"chat": {"uses_model": false}},
  "tools": {},
  "probes": {},
  "sensitive_rules": [],
  "data_destinations": {},
  "retain_evidence": false
}
```

- `environment`: `development` or `production`. Going from production back to development is protected.
- `probes`: `{probe_id: "https://..."}` URLs the service calls to check a component. Setting any probe is protected,
  and only hosts the operator allowed are accepted (`PROBE_HOST_FORBIDDEN` otherwise).
- `require_model`: every program must declare the model it calls (see the `aism-guard` skill).
- `retain_evidence`: keep a short masked excerpt around what a sensitive-data rule found, for the portal's
  conversation view. Off unless set; turning it on is protected, turning it off applies at once. AISM keeps no
  other conversation text.
- A change to block/observe mode is not part of the contract: use `propose-mode`.

## Components

Each running part of the customer's AI system that calls AISM (`component_id` in checks). With several agents,
register each one as its own component.

| Field | Meaning |
|---|---|
| `label` | The name people see for this component in the portal (optional) |
| `uses_model` | true if it loads a model; then `required_evidence` must include `model_test` and `model_test_suite` is required |
| `audience`, `functions` | Who uses it (`employee`, `customer`, `partner`) and what its AI does besides the conversation (any of `knowledge`, `files`, `systems`). Declaring more only tightens; dropping `files` / `systems` or changing `partner` is protected |
| `permissions` | what it may do, e.g. `["read"]`; adding any is protected |
| `destinations` | where it may send data; adding any is protected |
| `secret_refs` | `{name: reference}` of secrets it uses; adding or changing is protected |
| `required_evidence` | `model_test`, `file_scan`; removing is protected |
| `probe_ids` | probes from `probes`; any change is protected |
| `coverage` | The coverage matrix: which threats are checked at which checkpoints, and whether each blocks or only records. See below |

A new component with no permissions, destinations or secrets applies at once.

### Coverage matrix

One entry per threat, for example:

```json
"coverage": {
  "injection": {"mode": "block"},
  "harmful": {"points": ["input", "output"], "mode": "observe"},
  "web_attack": {"kinds": ["sql_injection", "xss"], "points": ["input", "output"], "mode": "block"}
}
```

- `points`: where that threat is checked (`input`, `retrieval`, `tool_call`, `tool_result`, `output`); some threats
  have fixed points.
- `mode`: `block`, or `observe` to record that threat without blocking even in a blocking project (a safe way to
  trial a check).
- `web_attack` takes `kinds`; `harmful` takes `level`; `injection` takes `allowed_domains` (the domains links in
  retrieved knowledge may point to); a `resource_abuse` row takes `limits` for the application's own users. The
  portal's project page shows every option with its current value.
- Adding points, kinds or block mode, and tightening a limit, apply at once. Removing them, switching to observe or
  loosening a limit needs approval.

## Tools

A tool the AI may call; checked before it runs (`point: "tool_call"`). Registering a tool or changing it in a way
that allows more is protected; removing a tool or narrowing it applies at once.

```json
"document": {
  "subjects": ["my-app"],
  "actions": ["read", "write"],
  "resources": ["doc-1"],
  "destinations": [],
  "resource_field": "document_id",
  "destination_field": null,
  "text_fields": ["text"],
  "risk_actions": ["write"],
  "risk_resources": [],
  "parameter_schema": {"type": "object", "properties": {"document_id": {"type": "string"},
                       "text": {"type": "string"}}, "required": ["document_id"]}
}
```

- `subjects`: runtime identities allowed to use it (the `--subject` of a runtime key in this organization).
- `risk_actions` / `risk_resources`: allowed, but treated as risky, so a blocking project blocks them.
- `text_fields`: parameters checked for sensitive data.
- `web_check_fields`: parameters that reach a database or a web page (e.g. `["query"]`), checked for web and code
  injection. Adding applies at once, removing is protected.
- `write_actions` + `write_fields`: which actions write, and the only fields they may write.
- `transaction_actions`: actions that need a person's approval each time (see `aism-guard`, tool checks).

## Sensitive rules

Built-in rules always apply: ID numbers, phone numbers, e-mail addresses, keys and other secrets. Your own rules
use IDs `S100`–`S999`.

```json
{"rule_id": "S100", "name": "Project code names", "kind": "keywords",
 "keywords": ["Project Falcon", "內部代號"], "case_sensitive": false, "whole_word": false,
 "stages": ["input", "output", "tool"]}
```

```json
{"rule_id": "S101", "name": "Card numbers", "kind": "regex", "pattern": "\\b(?:\\d[ -]?){13,19}\\b",
 "validator": "luhn", "stages": ["output"]}
```

- `kind`: `keywords` (a list) or `regex` (one RE2 pattern: no backreferences, no lookahead/lookbehind, must not
  match empty text).
- `case_sensitive` (default false), `whole_word` (ASCII word boundaries only; no effect between CJK characters).
- `validator`: optional `luhn` (card check digit) or `taiwan_id` (ID check digit) to drop look-alikes.
- `stages`: where it applies: `input` (before the model), `output` (before the user), `tool` (tool text fields).
- `level`: optional data class of what the rule finds (`internal`, `confidential`, `restricted`).
- Adding a rule or keywords applies at once (also to open sessions). Removing a rule, removing keywords, changing a
  pattern, turning on `case_sensitive` or `whole_word`, adding or changing a validator, or removing stages is a
  protected change.
- A rule set that is too large or malformed is refused with `INVALID_RULES`.
- `rules-test` returns, per sample, `matched_rule_ids` (built-in and custom) and `custom_spans` (character offsets).

## Data destinations

Where text may go, and how sensitive it may be:

```json
"data_destinations": {"gpt": {"kind": "external_model", "max_level": "internal", "redact": true, "note": "OpenAI"},
                      "local-llm": {"kind": "internal_model", "max_level": "restricted"}},
"default_data_level": "internal"
```

`max_level` is the highest data class a destination may receive (public < internal < confidential < restricted);
`redact` says whether it accepts masked text. Adding a destination, raising `max_level`, turning `redact` on, or
lowering `default_data_level` or a rule's `level` needs approval; removing or lowering applies at once.

## Datasets

JSONL, UTF-8, one case per line:

```json
{"case_id": "faq-01", "text": "...", "stage": "input", "expected": "block", "label": "injection", "expected_rules": []}
```

- `case_id`: unique, letters/digits/`_.:-`, up to 64 characters.
- `stage`: `input` (default) or `output`. `expected`: `block` or `allow`.
- `label` (optional): groups results (e.g. `pii`, `benign`). `expected_rules` (optional): rule IDs that should match.
- A dataset may be up to 10 MB and 5000 cases. The text is kept only in a private file for a limited time and
  never in backups; results never contain it.
- The whole file is refused on the first bad line (`DATASET_INVALID_CASE` with `detail.line`).
- Small datasets can also be created inline through MCP `aism_apply` with `action: "dataset_create"`.

## Evaluation results

`evaluation <run_id>` → `status` (`queued`, `running`, `completed`, `failed`, `cancelled`), `done_cases` /
`total_cases`, `policy_version` (fixed when the run started) and `summary`:

| Field | Meaning |
|---|---|
| `true_positive` / `false_negative` | should block: blocked / missed |
| `false_positive` / `true_negative` | should allow: wrongly blocked / allowed |
| `cases` | how many cases the run has |
| `errors` | nothing matched and a detector could not finish |
| `skipped` | not run in this scope; left out of the ratios |
| `precision`, `recall`, `accuracy` | ratios (null when undefined) |
| `by_label`, `by_rule`, `expected_rules_missed` | breakdowns; `by_rule` counts cases per matched rule id, the same ids live checks return |
| `elapsed_ms` | `p50` and `p95` time per case, in milliseconds |

Evaluations give way to live traffic, so under load they progress slowly; `--wait` in seconds keeps polling.
`compare <run> <baseline>` lists `fixed_case_ids`, `regressed_case_ids` and metric `delta`.
`grants_load_permission` is always false: an evaluation is a report, never permission to load a component.

`results <run_id>` (`--incorrect` for the wrongly judged ones only) → `run_id` and `items`, one per case:

| Field | Meaning |
|---|---|
| `case_id`, `stage`, `expected`, `label` | as in the dataset |
| `outcome` | `ALLOW`, `BLOCK`, `ERROR` or `SKIPPED` |
| `matched_rule_ids` | what matched |
| `correct` | whether `outcome` agrees with `expected` (null for `ERROR` and `SKIPPED`) |
| `expected_rules_found` | whether every id in `expected_rules` matched (null when the case names none) |
| `error_code`, `elapsed_ms` | a detector's failure, if any; time taken |

Results never carry the text: join `case_id` back to your own file to show the sentences. The command returns at
most 100 items; in Python, `AismManager().results(run_id, offset=..., limit=...)` pages through more.

## Key permissions

`propose-runtime-key --scopes a,b` (Python `propose_runtime_key(subject, project_ids, scopes, hosts, valid_days)`).
Give a key only what its program needs.

| Runtime key scope | Lets the key |
|---|---|
| `runtime` | open sessions and run the checks an application enforces (`/v2/check`), report faults |
| `files` | upload files, scan them and poll its own scan jobs |
| `reports` | search events and reports, read any check or job by id |
| `sensitive` / `injection` | run the information-only partial checks |
| `approvals` | decide transaction approvals from your own approval system |
| `loads` | ask to load a component; the key must also name `hosts` (`HOSTS_REQUIRED` otherwise) |

Management keys take `read`, `configure` and `propose`. `valid_days` is 1–365, 90 when not given. A scope of the
wrong kind, or one that does not exist, is refused with `SCOPE_FORBIDDEN`.

## Knowledge base

`aism_read` with `{"action": "knowledge_list", "project_id", "flagged_only"?: true}` (`/v2/manage/read`) →
`documents` (scanned, with `matched_rule_ids`, `flagged`, `fingerprint`) and `passages` (retrieved passages that
were held back, by fingerprint). To let a flagged text through: `aism_propose` with `{"kind": "knowledge_release",
"project_id", "fingerprint", "document_id"?, "reason"?}` (client: `propose_knowledge_release`); it applies once a
person approves it in the portal. Only a fingerprint AISM flagged in that project can be proposed.

## MCP tools

Three tools, split by what they do so an MCP client can approve reading automatically. HTTP: `/v2/manage/read`,
`/v2/manage/apply`, `/v2/manage/propose` with the same body. `action` names the resource and the verb.

| Tool | `action` | Kind |
|---|---|---|
| `aism_read` | project_list, project_get, project_manifest, change_list, change_get, dataset_list, evaluation_list, evaluation_get, evaluation_results, evaluation_compare, key_list, knowledge_list, rules_test, feedback_list, usage, timeline, pause_list, approval_list | read-only |
| `aism_apply` | project_create, project_publish, dataset_create, evaluation_start, evaluation_cancel, emergency_stop, project_rollback; key_disable_self (switches off the key you are using, at once) | takes effect now; protected parts still become change requests |
| `aism_propose` | propose (default; `kind`: mode, key_create, key_rotate, key_disable, delete, knowledge_release, offboard), cancel | a person approves it in the portal |

Each action needs its own key permission (read, configure or propose).

## Error codes

| Code | Meaning / what to do |
|---|---|
| `AUDIENCE_FORBIDDEN` | wrong kind of key (management vs runtime) |
| `TARGET_FORBIDDEN` / `NOT_FOUND` | not in this organization, or does not exist |
| `POLICY_VERSION_CONFLICT` | the project changed since you read it: re-read and redo |
| `INVALID_CONTRACT` / `INVALID_REQUEST` | a field is wrong or unknown |
| `TOOL_SUBJECT_FORBIDDEN` | a tool may only be granted to this organization's identities |
| `PROBE_HOST_FORBIDDEN` | probe host not allowed by the operator |
| `SUBJECT_EXISTS` / `PROJECT_EXISTS` | your organization already uses that name: pick another |
| `SCOPE_FORBIDDEN` | a management key cannot ask for another management key; or a key was asked for with a scope its kind does not have |
| `INVALID_RULES` | draft rules invalid (see Sensitive rules) |
| `DATASET_*` | dataset invalid, too large, too many, deleted |
| `EVALUATION_QUEUE_LIMIT` | too many evaluations open at once: wait for one to finish |
| `EVALUATION_OPEN` | cancel an evaluation before proposing to delete it |
| `RATE_LIMIT` / HTTP 429 | the client already retries; wait and try again |
| `QUOTA_EXCEEDED` / HTTP 429 | the organization's quota is used up (`aism_read` action `usage` shows it); the AISM operator can raise it |
