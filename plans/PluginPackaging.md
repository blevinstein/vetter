# Plugin packaging investigation

Status: investigation, nothing built. Question: should the `use-vet` skill ship as a plugin instead of the
manual copy documented in `AGENTS.md`?

## Today

- One skill, `skills/use-vet/SKILL.md`, canonical here. `AGENTS.md` tells users to `cp` it into `~/.claude/skills/use-vet`
  and `~/.cursor/skills/use-vet`, and to re-copy after every edit. Copies can drift from the canonical file.
- The skill is only useful when `vet` is installed and allowlisted in the harness (README step 2).
- No hooks: Overview.md ("Opt-in only — no global hook") chooses no hook or PATH shim, on purpose.

## What a plugin buys

- One install command per harness, versioned with the repo: `devin plugins install <owner>/vetter#plugins/use-vet`,
  Claude/Cursor/Codex marketplace entries. Updates through `devin plugins update` instead of re-copying.
- A manifest that can declare a description and keywords for discovery.
- The skill is a pure `SKILL.md`, so it works unchanged in every format (Devin, Claude, Cursor, Codex, Agent Plugins).

## What it cannot do

- Install `vet` or the daemon. The plugin is only the instruction; the binary comes from Homebrew/release assets (plans/Release.md).
  The skill already handles "vet not installed" (`command -v vet`), so a plugin installed without the binary degrades to bare curl.
- Enforce anything. A hook that rewrites `curl` to `vet curl` would contradict the opt-in design; do not add one without a threat-model change.

## Options

1. **Plugin in this repo (recommended).** `plugins/use-vet/` with the four manifests and `skills/use-vet/SKILL.md`. Move the
   canonical skill there (or symlink `skills/use-vet` to it) so there is one copy, plus marketplace files at the repo root.
   Replace the `AGENTS.md` copy instructions with install commands; keep a manual copy note for plain skills directories.
2. Skills-only bare repo layout (`skills/<name>/SKILL.md`): Devin already installs this form as a skills-only plugin named after the repo
   (here the name would be `vetter`). This repo already matches it, so `devin plugins install <owner>/vetter` may work today. Verify with
   `devin plugins install --local .` and `devin plugins list`; if it does, option 1 only adds Claude/Cursor/Codex coverage and a nicer name.
3. Leave as is. Cost: manual copies keep drifting.

## Hazards

- The repo root as a plugin would also expose `plans/`, `tools/` and the Rust sources to installers (git clone fetches everything); prefer the subfolder install.
- If another plugin or `~/.claude/skills/use-vet` also provides `use-vet`, the namespace is `/use-vet:use-vet` for the plugin and `use-vet` for the plain copy; both load. Remove the copies after installing.
- The skill text hard-codes exit codes 65, 77 and 78; the plugin version should track the CLI (Overview.md section 4) so a version bump in `vet` updates the plugin version.
- AGENTS.md rule: do not edit `plans/Overview.md` to match implementation. This doc is new and does not change the spec.

## Next step

Run option 2 locally first; it is a one-minute experiment and decides how much of option 1 is worth doing.
