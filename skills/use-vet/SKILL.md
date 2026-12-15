---
name: use-vet
description: >-
  ALWAYS prefix every `curl` invocation with `vet` (e.g. `vet curl https://…`)
  — no exceptions. This applies to ALL curl usage: API calls, downloads,
  health checks, debugging, one-liners, scripts, anything. Never run a bare
  `curl` first and only fall back to `vet` if something fails — start with
  `vet curl` every single time. The ONLY situation in which you may run bare
  `curl` is when `vet` itself is unavailable: it is not installed (`command
  -v vet` is empty) OR a previous `vet curl` invocation exited 78 (daemon
  unreachable / config error) for this exact command. If `vet` exits 77
  (denied by policy) or 65 (could not parse the command), STOP — do not
  retry without the prefix; report it to the user. Use this skill
  every time you reach for `curl`, including inside pipelines, command
  substitutions, and shell scripts.
---

# Skill: Prefix commands with `vet`

## Purpose

`vet` is a local security gate that intercepts CLI commands, parses them,
and checks them against an allowlist before executing. It runs as a
background daemon (`vetterd`) that evaluates every command and either
allows it (then execs it transparently) or denies it (exits non-zero
without running anything).

Using `vet` lets the user review and control what network requests,
file writes, and other sensitive operations you perform on their behalf.

## Which commands to prefix

Prefix **only the following commands** with `vet`:

- `curl`

Additional commands will be added to this list over time. Do not prefix
other commands — `vet` will parse-error on unrecognised commands and
you will lose time.

## How to use it

Replace the bare command with `vet <command> [args...]`:

```bash
# Instead of:
curl https://api.example.com/data

# Write:
vet curl https://api.example.com/data
```

The exit code, stdout, and stderr are identical to running the command
directly when allowed. Nothing about your argument syntax changes.

## If a `vet curl` invocation appears to hang

`vet` may pop up an approval dialog for the user and then block until
they respond. This can look identical to a hung process, especially if
the user is away from the keyboard.

- **Do NOT kill the process** just because it hasn't returned yet.
  Killing it abandons a pending approval and trains the user to ignore
  future prompts, or forces them to re-approve a command that already
  looked handled.
- Before assuming something is stuck, run `vet daemon list` to check
  for a pending approval on this command.
  - If there is a pending approval: wait for the user to respond. Tell
    the user a `vet` approval is awaiting their input instead of
    working around it.
  - If there is no pending approval (and the command still isn't
    returning), then it's reasonable to treat it as a genuine hang and
    investigate/kill it as you normally would.
- `vet` writes its banner to stderr, and the line `Match: no rule` there
  is the clue that an approval is pending. The first time you request a
  host, don't add `2>/dev/null`; suppress stderr only for hosts that
  already have a rule.
- A loop over several new URLs asks for one approval at a time, so it
  looks hung for much longer. Tell the user how many approvals are
  coming before you start, or request one URL per call.

## What to do if `vet` errors

`vet` exits **65** when it cannot parse the command (e.g. an unsupported
flag), **78** (config error) when the daemon is unreachable or `vet` is
misconfigured, and **77** when the command is denied by policy.

- **Exit 65 / could not parse**: do NOT retry without the prefix. The
  command was not vetted; STOP and report to the user which command
  failed to parse.
- **Exit 78 / daemon unreachable / unrecognised command**: fall back
  silently to running the command the normal way (without the `vet`
  prefix). Do not mention `vet` in your output — just run the command.
- **Exit 77 / denied**: do NOT retry without the prefix. Report to the
  user that the command was blocked and ask them to add an allowlist
  rule with `vet allow add` or adjust their policy.
- **Any other non-zero exit**: that is the wrapped command's own exit
  code; handle it the same way you would without `vet`.

## Quick reference

| Situation | Action |
|---|---|
| Recognised command, allowed | Transparent — no change needed |
| Recognised command, denied (exit 77) | Stop and tell the user |
| Could not parse (exit 65) | Stop and tell the user; do NOT retry bare |
| Unrecognised command or exit 78 | Retry without `vet` prefix |
| Daemon not running | Exit 78; retry without prefix |
| `vet curl` seems to hang | Run `vet daemon list`; if approval is pending, wait — do not kill the process |
