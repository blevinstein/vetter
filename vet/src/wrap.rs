//! `vet <cmd> [args...]` handler — the wrap-and-exec hot path.
//!
//! Parses the wrapped command, renders the §8.5 summary to stderr,
//! sends a [`vetter_core::wire::VetRequest`] over the daemon socket,
//! and acts on the [`vetter_core::wire::VetDecision`]:
//!
//! - `Allow`     → `execvp` the wrapped binary.
//! - `Deny`      → exit `77` (`EX_NOPERM`).
//! - `AllowOnce` → in Phase 3a we treat this conservatively as a deny.
//!   The Phase-4 UI will populate session-scope storage that turns it
//!   into a real allow.
//!
//! Fail-closed contract (`plans/TestingPlan.md` §4.9): every code
//! path that does not receive a final `decision: allow` exits without
//! ever calling `Command::exec`. A static check in tests verifies the
//! sentinel marker file is absent in deny / no-daemon paths.
//!
//! Stdout discipline (Phase 5.1): `vet` writes nothing of its own to
//! stdout on this path. Stderr carries every status line, every render
//! block, and every error message; stdout is reserved for the wrapped
//! command's bytes (after `execvp`) so `vet curl https://api/foo | jq .`
//! works unmodified. Regression-tested in
//! `vet/tests/wrap_cli.rs::allow_path_passes_through_curl_stdout_unchanged`
//! and the companion deny / fail-closed assertions.

use std::io::{self, Write};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitCode};

use vetter_core::matcher;
use vetter_core::parsers::{self, EnvSnapshot, StdinHandle};
use vetter_core::peer_cred::{assert_peer_is_self, peer_pid};
use vetter_core::pidfile;
use vetter_core::wire::{
    new_request_id, read_decision, write_frame, VetRequest, WireDecision, WireError,
    PROTOCOL_VERSION,
};
use vetter_core::{
    analyze, default_pidfile_path, default_socket_path, AnsiWriter, DefaultRenderer, ParsedCommand,
    PlainWriter, Renderer,
};

use crate::color::{self, Style};
use crate::messages::{explain_load_error, explain_parse_error, explain_resolve_error};
use crate::update_check;

/// Parser could not represent the invocation (`sysexits` EX_DATAERR).
/// Distinct from `EXIT_CONFIG` so callers never mistake a parse gap
/// for "vet unavailable".
pub(crate) const EXIT_PARSE: u8 = 65;
const EXIT_CONFIG: u8 = 78;
const EXIT_DENY: u8 = 77;

/// Run the full wrap pipeline: parse → render → ask daemon → exec or
/// refuse. `dry_run` flips the wire's `force_prompt` field so the
/// daemon's stub-deny path is taken even if a permissive rule exists.
pub fn run(
    argv: Vec<String>,
    dry_run: bool,
    quiet: bool,
    allowlist_override: Option<&Path>,
) -> ExitCode {
    let cmd = match argv.first() {
        Some(c) => c.as_str(),
        None => {
            eprintln!("vet: a wrapped command is required, e.g. `vet curl https://...`");
            return ExitCode::from(EXIT_CONFIG);
        }
    };

    // Hybrid argv0 resolution closes ThreatModel.md T4: a hardlink /
    // symlink / copy named `curl` that actually points at bash is
    // rejected here before any parser claims it. The returned
    // `resolved.resolved_path` is then used for the `exec` below so
    // vetting and execution bind to the same `(dev, ino)`.
    let resolved = match parsers::resolve_for_dispatch(cmd) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("vet: cannot route `{cmd}`: {}", explain_resolve_error(&e));
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    let parser = resolved.parser;

    let env = EnvSnapshot::from_process();
    let mut parsed = match parser.parse(&argv, StdinHandle::empty(), &env) {
        Ok(p) => p,
        Err(e) => {
            eprintln!(
                "vet: cannot vet `{cmd}` invocation: {}",
                explain_parse_error(&e)
            );
            return ExitCode::from(EXIT_PARSE);
        }
    };
    parsed.signals.extend(analyze(&parsed));

    // Render BEFORE the daemon round-trip so the user sees what was
    // sent even on a slow/missing daemon. Side-effect-free; the
    // daemon never reuses this rendered text.
    let style = color::pick(&io::stderr());
    if !quiet {
        if let Err(e) = render_to_stderr(&parsed, style) {
            eprintln!("vet: render failed: {e}");
            return ExitCode::from(EXIT_CONFIG);
        }
    }

    // Allowlist hint passed for parity with --explain. The daemon
    // owns its own copy of the store; this override only takes
    // effect when the daemon was started with VETTER_ALLOWLIST=path.
    // We surface it as a config error if the matcher can't even load
    // the local copy (so `vet` and `vetterd` agree on the rule set).
    if let Some(p) = allowlist_override {
        if let Err(e) = matcher::load_default(env.cwd.as_deref(), Some(p)) {
            eprintln!("vet: --allowlist load failed: {}", explain_load_error(&e));
            return ExitCode::from(EXIT_CONFIG);
        }
    }

    let id = new_request_id();
    let req = VetRequest {
        v: PROTOCOL_VERSION,
        id: id.clone(),
        cwd: env.cwd.clone(),
        agent_hint: detect_agent(&env),
        // Wire v2 sends only argv: the daemon re-runs the parser
        // on its own copy and matches against the daemon-derived
        // ParsedCommand. The local `parsed` value above is used
        // only for the stderr render so the user sees what was
        // sent. See plans/ThreatModel.md T2.
        argv: argv.clone(),
        force_prompt: dry_run,
    };

    let socket_path = default_socket_path();
    let dec = match round_trip(&socket_path, &req) {
        Ok(d) => d,
        Err(e) => {
            // Fail closed. Any error here — connection refused,
            // truncated frame, daemon panic — exits non-zero and
            // never reaches the exec branch.
            eprintln!("vet: {}", daemon_error(&socket_path, &e));
            return ExitCode::from(EXIT_CONFIG);
        }
    };

    if !quiet {
        update_check::warn_if_stale();
    }

    match dec.decision {
        WireDecision::Allow => {
            let _ = writeln!(io::stderr(), "vet: allow ({})", dec.reason);
            // execvp: replaces the current process. On success it
            // never returns; on failure it returns an io::Error and
            // we exit 78 without ever exec'ing.
            //
            // We exec the canonical `resolved.resolved_path` (not the
            // user-supplied `argv[0]`) so a same-UID racer cannot swap
            // the binary out from under us between vetting and exec.
            // `arg0(&argv[0])` keeps the program-visible argv[0]
            // unchanged — curl and friends inspect it.
            let err = Command::new(&resolved.resolved_path)
                .arg0(&argv[0])
                .args(&argv[1..])
                .exec();
            eprintln!("vet: failed to exec `{}`: {err}", argv[0]);
            ExitCode::from(EXIT_CONFIG)
        }
        WireDecision::Deny => {
            let _ = writeln!(io::stderr(), "vet: deny ({})", dec.reason);
            ExitCode::from(EXIT_DENY)
        }
        WireDecision::AllowOnce => {
            // Phase 3a has no session storage. The conservative
            // mapping documented in the plan: refuse to exec, exit
            // as deny. Phase 4 swaps this for a real one-shot allow.
            let _ = writeln!(
                io::stderr(),
                "vet: deny (allow_once is not yet supported in Phase 3a; treating as deny)"
            );
            ExitCode::from(EXIT_DENY)
        }
    }
}

fn round_trip(
    socket: &Path,
    req: &VetRequest,
) -> Result<vetter_core::wire::VetDecision, WireError> {
    vetter_core::socket_dir::verify_socket_parent(socket)?;
    let mut s = UnixStream::connect(socket)?;
    // Authenticate the peer BEFORE sending the request. The body
    // carries argv and cwd — both of which leak to a hijacker in the
    // same-UID-impersonation case covered by ThreatModel.md T1.
    // `assert_peer_is_self` calls `getpeereid(2)` on the connected
    // stream and bails with `WireError::PeerAuth` if the kernel
    // reports a UID we don't own.
    assert_peer_is_self(&s)?;
    // Same-UID racers slip past the UID check, so cross-check the
    // peer PID against the daemon pidfile's POSIX write-lock holder.
    // `pidfile::read_locker_pid` asks the kernel directly via
    // `fcntl(F_GETLK)`, so a hijacker that never `fcntl`-locked the
    // file fails with `locker = None` even if it forged the file's
    // body. ThreatModel.md T1 sequencing #1.
    let peer = peer_pid(&s)?;
    let pidfile_path = default_pidfile_path(socket);
    let locker = match pidfile::read_locker_pid(&pidfile_path) {
        Ok(p) => p,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(WireError::Io(e)),
    };
    if locker != Some(peer) {
        return Err(WireError::PeerPidMismatch { peer, locker });
    }
    write_frame(&mut s, req)?;
    read_decision(&mut s, &req.id)
}

fn detect_agent(env: &EnvSnapshot) -> Option<String> {
    // Best-effort sniff. Each agent harness sets at least one
    // distinctive env var; we just return the first that hits.
    for (key, label) in [
        ("CLAUDE_CODE", "claude-code"),
        ("CURSOR_AGENT", "cursor"),
        ("AIDER_MODEL", "aider"),
    ] {
        if env.get(key).is_some() {
            return Some(label.to_string());
        }
    }
    None
}

fn render_to_stderr(p: &ParsedCommand, style: Style) -> io::Result<()> {
    let stderr = io::stderr();
    let mut handle = stderr.lock();
    match style {
        Style::Plain => DefaultRenderer.render(p, None, &mut PlainWriter(&mut handle)),
        Style::Ansi => DefaultRenderer.render(p, None, &mut AnsiWriter(&mut handle)),
    }
}

fn daemon_error(socket: &Path, e: &WireError) -> String {
    match e {
        WireError::Io(io_err)
            if matches!(
                io_err.kind(),
                std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
            ) =>
        {
            format!(
                "vetterd is not reachable at {}. Start it with `vet daemon start`.",
                socket.display()
            )
        }
        WireError::PeerAuth { expected, peer } => format!(
            "refusing to talk to {}: socket peer runs as uid {peer}, expected uid {expected}. \
             Another process may have hijacked the daemon socket path; check `vet daemon status` \
             and the contents of {}.",
            socket.display(),
            socket.display()
        ),
        WireError::PeerPidMismatch { peer, locker } => {
            let pidfile = default_pidfile_path(socket);
            let locker_msg = match locker {
                Some(p) => format!(
                    "but the pidfile lock at {} is held by pid {p}",
                    pidfile.display()
                ),
                None => format!(
                    "but the pidfile at {} is not locked by any process \
                     (stale daemon, or a same-UID racer that did not lock the file)",
                    pidfile.display()
                ),
            };
            format!(
                "refusing to talk to {}: socket peer pid is {peer}, {locker_msg}. \
                 Run `vet daemon status` to investigate.",
                socket.display()
            )
        }
        other => format!(
            "daemon protocol error talking to {}: {other}",
            socket.display()
        ),
    }
}
