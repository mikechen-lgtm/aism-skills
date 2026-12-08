---
name: aism-setup
description: Connect this computer to the AISM security service by storing the AISM management key (and optionally a runtime key) safely and proving the connection works. Use this whenever someone pastes or mentions an AISM key, says "set up AISM", "connect AISM", "install AISM Skills", gives an AISM service address or CA file, or another AISM skill reports missing configuration. Run it before aism-platform or aism-guard if `aism_client.py doctor` has not passed yet.
---

# AISM setup

AISM is a hosted security-check service. People sign in to its portal; AI assistants use keys:

- a **management key** (organization-wide) lets the `aism-platform` skill set up projects, rules, test datasets and
  evaluations, and *propose* changes that a person must approve in the portal;
- a **runtime key** lets application code run checks (`aism-guard`).

Your job here is to put the key where tools can read it but nobody else can, and prove it works.

## Steps

1. **Get what you need.** The service address (`https://...`), the key, and, if the service uses a private CA, the CA
   certificate file. Ask only for what is missing.
2. **Store it with the bundled client, never by echoing it.** Pass the key on standard input so it does not land in
   shell history or in the process list:

   ```bash
   printf '%s\n' "$KEY" | python <skill>/scripts/aism_client.py save-config \
       --base-url https://aism.example:8443 --ca-file ./aism-ca.crt --management-key
   ```

   This writes `~/.config/aism/aism.env` (folder 700, file 600). Best of all, let the person type the key
   themselves: without stdin input the command prompts for it with hidden input (in Claude Code they can run it
   with a leading `!`). If they already pasted it in chat, pipe it in as above rather than writing it into any file
   in the project. For a runtime key
   use `--runtime-key` and add `--target-id` / `--component-id`.
   If they want a per-project file instead, set `AISM_CONFIG=<path>` for every command, keep that file out of
   version control (check `.gitignore`), and give it mode 600.
3. **Prove it.** Run `python <skill>/scripts/aism_client.py doctor`. It reports which keys work, the organization and
   its projects, without printing any key. For a runtime key, `selftest` additionally checks that ordinary text
   passes and a prompt-injection sentence is blocked.
4. **Report back** what was stored where, what `doctor` showed, and what the person can do next (for example: "ask
   me to create a project" or "ask me to add AISM checks to your chatbot").

## Rules

- Never print, log, commit or repeat a key back in your reply. If you must refer to it, say "the key you gave".
- Never store a key in the repository, in code, or in a file other users can read.
- If `doctor` fails, explain the error code (wrong address, CA file, expired or disabled key) and fix the
  configuration; do not work around TLS checks.
- A management key cannot run checks and a runtime key cannot manage; if a command says `AUDIENCE_FORBIDDEN`, the
  other kind of key is needed.
