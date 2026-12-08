---
name: aism-platform
description: Operate the AISM security platform with a management key - create and configure projects (components, tools), add custom sensitive-data rules and try them on samples, upload test datasets, run batch evaluations and compare re-tests, and propose protected changes (block/observe mode, keys, tool grants, loosening rules, deleting data) for a person to approve in the AISM portal. Use this whenever someone asks to set up, change, test or report on anything in AISM, including requests like "block messages that mention Project X", "switch to observe mode", "give my app a key", "how well does AISM catch these cases", even if they do not say "AISM platform".
---

# AISM platform

You act for a customer organization through its **management key** (set up by `aism-setup`; check with
`python <skill>/scripts/aism_client.py doctor`). Everything goes through the bundled client, as a command or as
`from aism_client import AismManager`.

## What you may do directly, and what only a person can approve

AISM separates changes by risk. **You never get around this, and you never claim a protected change is done.**

| Applies at once | Becomes a proposal a person approves in the portal |
|---|---|
| Create a project; add a component with no permissions or destinations | Switch block / observe mode |
| Narrow things: remove a tool, permission, destination or resource | Create, rotate or disable a key (except disabling your own) |
| Add a sensitive rule or keywords | Register a tool or grant it to an identity |
| Try rules on samples; upload datasets; run, read, compare evaluations | Widen component permissions or destinations; set probe URLs |
| Disable the management key you are using | Remove or loosen a sensitive rule; delete a dataset or evaluation |

When a call returns a `change_request` (or a proposal), tell the person in plain words what you proposed, that it has
**not** taken effect, and give them its `confirm_url` to review and approve with their password. You can check its
status later with `change <cr_id>`. Never ask for their portal password, and never try another route to the same
result. A new runtime key's secret is shown only to the person who approves it; you will get its id and prefix.

## Common requests

- **See what exists:** `projects`, `project <id>` (full contract and current version), `manifest <id>`.
- **Create a project:** `create-project <id> --contract contract.json` (see `references/contract.md`). Protected parts
  of the contract come back as a proposal; the rest is created.
- **Change a project:** read it, edit the contract, `publish <id> --contract file.json`. In Python,
  `AismManager().update(project_id, lambda c: c["sensitive_rules"].append(rule))` does the read-edit-publish with
  the right expected version. If you get `POLICY_VERSION_CONFLICT`, re-read and redo the edit.
- **Sensitive rules:** add to `sensitive_rules` in the contract (format in `references/contract.md`). Before publishing,
  try the draft: `rules-test <id> --rules draft.json --sample "..." --sample "..."`; after publishing, try the live
  rules without `--rules`. Show the person which samples matched which rule. Samples are not stored.
- **Datasets and evaluation:** write JSONL (one case per line, format in `references/contract.md`), then
  `upload-dataset <project> cases.jsonl --name ...` and `evaluate <project> <dataset_id> [--scope sensitive]`. Use
  `--scope sensitive` when only sensitive-data rules matter (much faster); the default runs every detector. Report
  precision, recall, false positives (`false_positive`: wrongly blocked) and false negatives (`false_negative`:
  missed), and list the wrongly judged cases from `results <run_id> --incorrect`. After a change, run again with
  `--baseline <earlier run>` and report `compare` (fixed / regressed cases). An evaluation is a report only; it never
  grants permission to load a component.
- **Mode, keys, deletion:** `propose-mode <id> observe|block`, `propose-runtime-key --subject app-name --projects p`
  (`--scopes`, default `runtime` only: add `files` for file scans, `reports` to read events; all of them are in
  `references/contract.md`), `propose-rotate-key <key_id>`, `propose-disable-key <key_id>`,
  `propose-delete dataset|evaluation <id>`. A mode change has no end date: it stays until someone proposes the
  change back.

## Good habits

- Say what you are about to change before changing it, and afterwards say what changed (version id) versus what is
  waiting for approval.
- Prefer the smallest change that does the job; narrowing is always safe to apply.
- Use test or synthetic data in datasets and samples unless the person says the data may go to AISM.
- Never print or store keys; the client never shows them.

## Reference

- `references/contract.md`: project contract fields, sensitive rule format, dataset format, evaluation results, key
  permissions and error codes.
- `scripts/aism_client.py --help`: every command.
