# AGENTS.md

Guidance for AI coding agents (Cursor, Claude Code, Codex, etc.)
working on the `vetter` project. Humans should read this too.

## Using `vet` while working on this repo

This repo ships a skill that instructs agents to route certain commands
through `vet` itself. Read and follow it before running any commands:

```
~/.claude/skills/use-vet/SKILL.md
```

In short: prefix `curl` calls with `vet` (e.g. `vet curl https://…`).
If `vet` exits 78 (daemon down / config error), retry without the prefix.
If it exits 77 (denied) or 65 (could not parse), stop and tell the user.
After editing the skill, re-copy it to each installed location below.

The skill lives outside this repo because it applies globally across all
projects, not just `vetter`. The canonical source is kept in the repo at
[`skills/use-vet/SKILL.md`](skills/use-vet/SKILL.md). New users should
install it once for each agent runtime they use:

```bash
# Claude Code
mkdir -p ~/.claude/skills/use-vet
cp skills/use-vet/SKILL.md ~/.claude/skills/use-vet/SKILL.md

# Cursor
mkdir -p ~/.cursor/skills/use-vet
cp skills/use-vet/SKILL.md ~/.cursor/skills/use-vet/SKILL.md
```

## What this project is

`vetter` is a local security gate that sits between an LLM coding agent
and "dangerous" CLI commands. The CLI is named `vet`. See
[plans/Overview.md](plans/Overview.md) for the full architecture, threat
model, and design rationale — read it before making non-trivial changes.

## Where to find things

| You want to... | Read |
|---|---|
| Get oriented quickly (crate map, key file paths) | [plans/RepoMap.md](plans/RepoMap.md) |
| Understand the architecture, types, or rule model | [plans/Overview.md](plans/Overview.md) |
| Find what the next task is | [TODO.md](TODO.md) |
| Find what to test for a given component | [plans/TestingPlan.md](plans/TestingPlan.md) |
| Understand the CLI surface and exit codes | [plans/Overview.md §4](plans/Overview.md) |
| Understand the parser plugin contract | [plans/Overview.md §8](plans/Overview.md) |
| Understand risk-signal heuristics | [plans/Overview.md §9](plans/Overview.md) |
| Understand allowlist YAML schema, matcher, signals | [plans/RepoMap.md §2–5](plans/RepoMap.md) |
| Threat model + hardening backlog | [plans/ThreatModel.md](plans/ThreatModel.md) |
| Build / run / smoke-test the macOS app | [plans/MacOSApp.md](plans/MacOSApp.md) |
| Sign, notarise, publish to the Homebrew tap | [plans/Release.md](plans/Release.md) |
| Linux desktop app: status, gaps vs macOS, plan | [plans/LinuxApp.md](plans/LinuxApp.md) |
| Notification UI card catalogue | [plans/ApprovalUI.md](plans/ApprovalUI.md) |

If you're picking up a fresh task: open [TODO.md](TODO.md) first, find
the in-progress (`[~]`) phase or the next not-started (`[ ]`) phase,
and consult the cited section of `Overview.md` / `TestingPlan.md` for
detail.

## Workspace layout

Rust workspace, `cargo` for everything:

- `vetter-core/` — shared library: `ParsedCommand`, `Effect`, parser
  registry, renderer, risk analyzer, wire types. The single API every
  downstream consumer reads from.
- `vet/` — primary CLI binary; agent harnesses allowlist `vet *`.
- `vetterd/` — long-running per-user daemon (Phase 3+).

For a detailed map of every submodule, key file paths, the allowlist
YAML schema, curl parser internals, and signal types, see
[plans/RepoMap.md](plans/RepoMap.md).

## How to build and test

```bash
cargo fmt --all
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo clippy --workspace --all-targets               -- -D warnings
cargo test  --workspace --all-features
```

The `--all-features` runs enable the test-only `noop` parser used by
integration tests in `vetter-core/tests/`. CI runs both feature
configurations.

### Debugging a running daemon

The release profile sets `strip = "symbols"`, so a stack trace from a
release binary is bare addresses. Get a symbolized one without editing
`Cargo.toml`:

```sh
CARGO_PROFILE_RELEASE_STRIP=none CARGO_PROFILE_RELEASE_DEBUG=1 \
    cargo build --release -p vetterd -p vet
```

Before reaching for a debugger, take a thread census. It costs nothing
and is often enough on its own:

```sh
for t in /proc/$PID/task/*; do
    printf '%-8s %-20s %s\n' "$(basename "$t")" "$(cat "$t/comm")" "$(cat "$t/wchan")"
done
```

The daemon names its threads (`vetterd-accept`, `vetterd-admin`,
`vetterd-notify`, `vetterd-tray`), so **which threads exist is itself
diagnostic**: a daemon showing only two is still in startup no matter
what it has already logged. That is what located the 2026-09-09 startup
stall, after stack traces had pointed the wrong way.

Two traps when reading those traces:

- The optimized build folds identical generic instantiations, so a
  symbolized frame can name the wrong type — an `mpsc` `recv` was
  attributed to `Channel<vetterd::tray::TrayJob>` in a daemon where the
  tray was not involved. Trust the shape, not the type parameter.
- Sample *while* the symptom is present. A trace taken after a transient
  stall shows the healthy steady state and reads as a contradiction.

## Running the app locally

### macOS

The daemon **must** run inside the `Vetter.app` bundle: that's where Launch
Services applies `LSEnvironment`, `UNUserNotificationCenter` recognises the
code-signed identity, and the menu-bar status item registers correctly.
Starting the daemon any other way (`cargo run --bin vetterd`, exec'ing
`target/release/vetterd` directly, or `vet daemon start` without a built
`Vetter.app`) yields a half-running daemon that hangs every prompt-class
request — the default `VETTERD_NOTIFIER=mac` notifier refuses to install
if the executable is not under `Vetter.app/Contents/MacOS/` and exits with
code 78.

Build and launch:

```sh
tools/build-app.sh --release
open target/Vetter.app
export PATH="$PWD/target/Vetter.app/Contents/MacOS:$PATH"
vet curl https://prompt-test.example/    # triggers banner + popover
```

The full walkthrough (first-run permission prompts, autostart, audit log) is
in [plans/MacOSApp.md](plans/MacOSApp.md). A signed + notarised bundle for
distribution is built by [`tools/release.sh`](tools/release.sh) — see
[plans/Release.md](plans/Release.md) for the Apple-side prereqs.

### Ubuntu (Phase 6, planned for v0.2)

Source-build path for Ubuntu development:

```sh
tools/install-deps.sh --run     # system build deps; see the script for the list
cargo build --release -p vetterd -p vet
export PATH="$PWD/target/release:$PATH"
tools/install-desktop.sh        # desktop entry + icon: without it the window
                                # and its banners fall back to a generic icon
vet daemon start
vet curl https://prompt-test.example/    # D-Bus banner with Approve/Reject
```

There is no `.deb` and no systemd unit. `cargo deb`,
`[package.metadata.deb]` and `vetter.service` were described here before
they existed and still do not; `plans/LinuxApp.md` §4.3 defers packaging
to a release tarball, and §3.3 catalogues the rest of that drift.

The daemon **expects** a graphical session: the default `VETTERD_NOTIFIER=linux`
refuses to install if `$DBUS_SESSION_BUS_ADDRESS` is unset, and exits with
code 78. For SSH / CI / container use, set `VETTERD_NOTIFIER=noop` (see below).

See [plans/LinuxApp.md](plans/LinuxApp.md) for the full operational guide
and [plans/Release.md](plans/Release.md) §"Linux / Launchpad PPA" for the
maintainer-side flow.

#### Verifying a UI change

After any daemon change, rebuild **and restart** before testing:

```sh
cargo build --release -p vetterd -p vet
vet daemon stop && vet daemon start
```

A running daemon keeps the binary it started with. Testing a UI change
against a stale daemon looks exactly like the feature not working, and
has already cost this project a full debugging round.

`tools/park-spread.sh` parks one request per element of the card
catalogue — pills, dry-run wrapper, both `Open file` cases, loopback vs
unknown host, a markup-hostile URL — which is otherwise reconstructed by
hand every time. `tools/dev-window.sh` renders the window against a
nested X server and captures a PNG: the window cannot raise itself on
Wayland without an activation token, so that is the only scripted way to
look at it (read its header for a current limitation).

### Headless / CI / dev workflows

Set `VETTERD_NOTIFIER=noop` to skip the UI entirely. Every prompt-class
request will then block until it is resolved via the admin socket:

```sh
vet daemon list              # show pending requests
vet daemon approve <id>
vet daemon reject <id>
vet daemon open              # raise the approval window (Linux, GUI session)
```

This is the intended path for headless CI, SSH sessions, and lifecycle
smoke checks.

## Conventions

- **Unit tests live in their own files**, never inline in the source
  module. For each `<crate>/src/path/to/foo.rs` (or `foo/mod.rs`) that
  needs unit tests, put the tests in `<crate>/src/tests/<flattened>.rs`
  (e.g. `src/matcher/loader.rs` → `src/tests/matcher_loader.rs`,
  `src/parsers/curl/state.rs` → `src/tests/parsers_curl_state.rs`),
  and declare in the source file:
  ```rust
  #[cfg(test)]
  #[path = "tests/foo.rs"]            // or "../tests/...", "../../tests/..."
  mod tests;
  ```
  Inside the tests file, `super::*` resolves to the source module's
  namespace, so private items remain reachable. **Do not** reintroduce
  inline `#[cfg(test)] mod tests { ... }` blocks — having a single
  discoverable `tests/` directory per crate keeps grep-for-test-name
  cheap and the source files focused on production code.
  Cross-crate or black-box tests still belong under `<crate>/tests/`
  as Cargo integration tests.
- Snapshot tests use `insta`. After intentional output changes, run
  `INSTA_UPDATE=always cargo test --workspace --all-features` and
  commit the regenerated `.snap` files alongside the code change.
  Never let CI silently update snapshots.
- The renderer is command-agnostic: it iterates `ParsedCommand.effects`
  and never branches on `command`. New parsers add a file under
  `vetter-core/src/parsers/<name>.rs` and a fixture corpus under
  `vetter-core/tests/corpus/<name>/`. No core changes.
- Parser-specific risk signals (e.g. curl `--insecure`) are pushed by
  the parser into `ParsedCommand.signals`. The generic analyzer in
  `vetter-core::signals::analyze` only handles items from
  [plans/Overview.md §9](plans/Overview.md) generic list.
- Failing closed beats failing open. If a parser cannot represent an
  invocation precisely, return `ParseError` so `vet` refuses to run
  rather than silently mis-vetting.
- Adding a curl `FlagId` touches three places: the table in
  `parsers/curl/flags.rs`, the exhaustive `match` in
  `parsers/curl/state.rs`, and the exhaustiveness test in
  `src/tests/parsers_curl_state.rs`. `curl --help all` marks
  value-taking flags with `<...>` or `[...]`.
- A curl flag that changes destination, body, or auth and cannot be
  modelled with the existing `Effect` types must return `ParseError`,
  never be ignored. Only flags with no security meaning belong under
  `FlagId::Ignored`.
- Exit codes per [plans/Overview.md §4](plans/Overview.md): `0` allowed
  + ran, `65` parse failure (`ParseError`: the
  parser cannot represent the invocation, including unknown flags),
  `77` denied, `78` config error / daemon unreachable, otherwise the
  wrapped command's exit code. Callers may fall back to the bare
  command only on 78, never on 65. Wrapped-command exit codes can
  collide with 65/77/78; that is inherent to exec-and-propagate.

## When you finish a task

1. Update [TODO.md](TODO.md): change `[ ]` to `[x]` for the items you
   completed; flip the phase tag to `[x] done` if everything in that
   phase is now ticked.
2. Run the full verification block above; do not skip clippy or fmt.
3. If you added new tests or changed snapshots, confirm the diffs are
   intentional before committing.

## Things to avoid

- Branching on `ParsedCommand.command` outside of parser code (renderer,
  analyzer, matcher must stay command-agnostic).
- Leaking header values into rendered output, popover UI, or test
  fixtures. The renderer treats every header value as sensitive and
  always redacts via the recipe in
  [vetter-core/src/render/redact.rs](vetter-core/src/render/redact.rs);
  any new code path that touches a `Header` value should funnel
  through it. Audit logs do still store `argv` verbatim — see
  [plans/ThreatModel.md "Audit-log leak"](plans/ThreatModel.md) for
  the open hardening item.
- Adding a TTY prompt path to `vet`. Approvals must go through the
  daemon's separate-channel UI; see [plans/Overview.md §2, §4](plans/Overview.md).
- Editing `plans/Overview.md` or `plans/TestingPlan.md` to fit the
  implementation. They are the spec; raise discrepancies in PR
  description or open questions section, don't silently rewrite the
  spec.
- `pkill -f <pattern>` where the pattern could match your own shell. It
  matches the invoking command line and kills the session mid-cleanup.
  This has now caught three separate agents in this repo. Key teardown
  off a marker unique to the child instead:
  ```sh
  for p in $(pgrep -f 'release/vetterd'); do
      grep -qa "MY_MARKER=$$" "/proc/$p/environ" && kill "$p"
  done
  ```
- Putting a Unix socket under a long scratch path. `sun_path` is 108
  bytes and the daemon refuses anything longer, so agent scratch
  directories overflow it. Use `/run/user/$(id -u)/...`.
- Assuming `rustup`'s `stable` is current. `rust-toolchain.toml` pins
  the *channel*, not a version, and rustup does not refresh a stale
  one — a long-installed `stable` fails the workspace MSRV with an
  error that reads like a project bug. `rustup update stable` first.
