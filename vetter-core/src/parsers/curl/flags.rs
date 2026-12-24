//! Curl flag table + argv tokeniser.
//!
//! This module is the data half of the curl parser: a static description
//! of the flags we recognise, plus a tokeniser that walks an argv slice
//! and emits one [`Token`] per flag/positional. Collection and
//! finalisation live in [`super::state`].
//!
//! The table covers modelled flags, benign value-taking flags that are
//! consumed and ignored, and flags that fail closed. Long names resolve
//! like curl's: an exact match wins, otherwise a unique prefix of a
//! long name is accepted. Anything else, including an ambiguous prefix
//! and any unlisted short character, is a [`ParseError`]: a flag whose
//! arity is unknown cannot be skipped without risking a value being
//! read as a URL.

use crate::parsers::ParseError;

/// Whether a flag consumes a value and how many times it may appear.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlagKind {
    /// No value; presence-only.
    Bool,
    /// Takes one value; later occurrences override earlier ones.
    Value,
    /// Takes one value per occurrence; all are kept in order.
    MultiValue,
}

/// Stable identifier for every flag we recognise. The `state` module
/// does an exhaustive `match` over this so adding a variant forces an
/// update there too.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FlagId {
    Request,
    Header,
    Data,
    DataRaw,
    DataBinary,
    DataAscii,
    DataUrlencode,
    User,
    Insecure,
    Output,
    OutputDir,
    NoClobber,
    CreateDirs,
    RemoteName,
    RemoteHeaderName,
    UploadFile,
    Location,
    Proxy,
    UserAgent,
    Netrc,
    CaCert,
    Resolve,
    UnixSocket,
    Get,
    Head,
    Silent,
    Verbose,
    Fail,
    ShowError,
    ProgressBar,
    Config,
    Next,
    Form,
    FormString,
    Cert,
    Key,
    CertType,
    KeyType,
    Pass,
    Pubkey,
    Engine,
    Cookie,
    CookieJar,
    DumpHeader,
    Trace,
    TraceAscii,
    EtagSave,
    EtagCompare,
    WriteOut,
    /// `--url <u>`: a URL source equivalent to a positional URL.
    UrlFlag,
    /// `--json <data>`: `--data-binary` plus JSON `Content-Type` / `Accept`.
    Json,
    /// `--oauth2-bearer <token>`: bearer auth; the token is dropped.
    Oauth2Bearer,
    /// `--aws-sigv4 <provider>`: request signing via an `Authorization` header.
    AwsSigv4,
    /// `--netrc-file <file>`: netrc auth from an explicit file.
    NetrcFile,
    /// `--netrc-optional`: netrc auth when an entry exists.
    NetrcOptional,
    /// `--remote-name-all`: `-O` semantics for every URL.
    RemoteNameAll,
    /// `--abstract-unix-socket <name>`.
    AbstractUnixSocket,
    /// Value flag naming a file curl reads (CA dir, CRL, proxy TLS
    /// material, entropy file). Handled by the flag's long name.
    ReadFile,
    /// `--proxy-cert <cert[:password]>`.
    ProxyCert,
    /// Value flag naming a file curl writes (`--libcurl`, `--hsts`,
    /// `--alt-svc`, `--stderr`). `-` means stdout and is not a file.
    WriteFile,
    /// Value flag naming a file curl both reads and writes.
    ReadWriteFile,
    /// `--out-null`: discard response bytes instead of writing them.
    OutNull,
    /// `--socks4` / `--socks4a` / `--socks5` / `--socks5-hostname` /
    /// `--proxy1.0`: a proxy given as `host[:port]`; the scheme comes
    /// from the flag's long name.
    ProxyHostPort,
    /// Flags that redirect where or how the connection is made
    /// (`--connect-to`, `--doh-url`, `--dns-servers`); surfaced as a
    /// `ResolveOverride` signal.
    DestOverride,
    /// Flags whose effect on the request cannot be represented; the
    /// parser refuses rather than mis-vet.
    Unsupported,
    /// Value-taking flag with no effect on what vet renders or gates.
    /// The value is consumed and dropped (never stored), so credential
    /// values such as `--proxy-user` cannot reach `extras` or audit.
    Ignored,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlagSpec {
    pub id: FlagId,
    pub short: Option<char>,
    pub long: Option<&'static str>,
    pub kind: FlagKind,
}

/// Spec for a value-taking flag with no short form, dispatched by id.
const fn long_only(id: FlagId, long: &'static str, kind: FlagKind) -> FlagSpec {
    FlagSpec {
        id,
        short: None,
        long: Some(long),
        kind,
    }
}

/// Spec for a value-taking flag whose value is irrelevant to vetting.
const fn ignored(short: Option<char>, long: &'static str) -> FlagSpec {
    FlagSpec {
        id: FlagId::Ignored,
        short,
        long: Some(long),
        kind: FlagKind::Value,
    }
}

/// Spec for a presence-only flag with no effect on vetting.
const fn ignored_bool(short: Option<char>, long: &'static str) -> FlagSpec {
    FlagSpec {
        id: FlagId::Ignored,
        short,
        long: Some(long),
        kind: FlagKind::Bool,
    }
}

/// The recognised flag set. Order is informational only; lookup is
/// linear and the table is small enough that hashing isn't worth it.
pub const FLAG_SPECS: &[FlagSpec] = &[
    FlagSpec {
        id: FlagId::Request,
        short: Some('X'),
        long: Some("request"),
        kind: FlagKind::Value,
    },
    FlagSpec {
        id: FlagId::Header,
        short: Some('H'),
        long: Some("header"),
        kind: FlagKind::MultiValue,
    },
    FlagSpec {
        id: FlagId::Data,
        short: Some('d'),
        long: Some("data"),
        kind: FlagKind::MultiValue,
    },
    FlagSpec {
        id: FlagId::DataRaw,
        short: None,
        long: Some("data-raw"),
        kind: FlagKind::MultiValue,
    },
    FlagSpec {
        id: FlagId::DataBinary,
        short: None,
        long: Some("data-binary"),
        kind: FlagKind::MultiValue,
    },
    FlagSpec {
        id: FlagId::DataAscii,
        short: None,
        long: Some("data-ascii"),
        kind: FlagKind::MultiValue,
    },
    FlagSpec {
        id: FlagId::DataUrlencode,
        short: None,
        long: Some("data-urlencode"),
        kind: FlagKind::MultiValue,
    },
    FlagSpec {
        id: FlagId::User,
        short: Some('u'),
        long: Some("user"),
        kind: FlagKind::Value,
    },
    FlagSpec {
        id: FlagId::Insecure,
        short: Some('k'),
        long: Some("insecure"),
        kind: FlagKind::Bool,
    },
    FlagSpec {
        id: FlagId::Output,
        short: Some('o'),
        long: Some("output"),
        kind: FlagKind::Value,
    },
    // `--output-dir <dir>` is curl 7.73+; last-occurrence-wins, so
    // FlagKind::Value (mirrors `--cookie-jar`).
    FlagSpec {
        id: FlagId::OutputDir,
        short: None,
        long: Some("output-dir"),
        kind: FlagKind::Value,
    },
    // `--no-clobber` flips `FileWrite.overwrite` to `false`. Bool —
    // curl has no positive `--clobber` form (presence only).
    FlagSpec {
        id: FlagId::NoClobber,
        short: None,
        long: Some("no-clobber"),
        kind: FlagKind::Bool,
    },
    // `--create-dirs` lets the FileWrite path land arbitrarily deep
    // below `--output-dir` (or under `-o`'s parent) by creating any
    // missing components. Pushed as a signal in state.rs.
    FlagSpec {
        id: FlagId::CreateDirs,
        short: None,
        long: Some("create-dirs"),
        kind: FlagKind::Bool,
    },
    FlagSpec {
        id: FlagId::RemoteName,
        short: Some('O'),
        long: Some("remote-name"),
        kind: FlagKind::Bool,
    },
    FlagSpec {
        id: FlagId::RemoteHeaderName,
        short: Some('J'),
        long: Some("remote-header-name"),
        kind: FlagKind::Bool,
    },
    FlagSpec {
        id: FlagId::UploadFile,
        short: Some('T'),
        long: Some("upload-file"),
        kind: FlagKind::Value,
    },
    FlagSpec {
        id: FlagId::Location,
        short: Some('L'),
        long: Some("location"),
        kind: FlagKind::Bool,
    },
    FlagSpec {
        id: FlagId::Proxy,
        short: Some('x'),
        long: Some("proxy"),
        kind: FlagKind::Value,
    },
    FlagSpec {
        id: FlagId::UserAgent,
        short: Some('A'),
        long: Some("user-agent"),
        kind: FlagKind::Value,
    },
    FlagSpec {
        id: FlagId::Netrc,
        short: Some('n'),
        long: Some("netrc"),
        kind: FlagKind::Bool,
    },
    FlagSpec {
        id: FlagId::CaCert,
        short: None,
        long: Some("cacert"),
        kind: FlagKind::Value,
    },
    FlagSpec {
        id: FlagId::Resolve,
        short: None,
        long: Some("resolve"),
        kind: FlagKind::MultiValue,
    },
    FlagSpec {
        id: FlagId::UnixSocket,
        short: None,
        long: Some("unix-socket"),
        kind: FlagKind::Value,
    },
    FlagSpec {
        id: FlagId::Get,
        short: Some('G'),
        long: Some("get"),
        kind: FlagKind::Bool,
    },
    FlagSpec {
        id: FlagId::Head,
        short: Some('I'),
        long: Some("head"),
        kind: FlagKind::Bool,
    },
    FlagSpec {
        id: FlagId::Silent,
        short: Some('s'),
        long: Some("silent"),
        kind: FlagKind::Bool,
    },
    FlagSpec {
        id: FlagId::Verbose,
        short: Some('v'),
        long: Some("verbose"),
        kind: FlagKind::Bool,
    },
    FlagSpec {
        id: FlagId::Fail,
        short: Some('f'),
        long: Some("fail"),
        kind: FlagKind::Bool,
    },
    FlagSpec {
        id: FlagId::ShowError,
        short: Some('S'),
        long: Some("show-error"),
        kind: FlagKind::Bool,
    },
    FlagSpec {
        id: FlagId::ProgressBar,
        short: Some('#'),
        long: Some("progress-bar"),
        kind: FlagKind::Bool,
    },
    FlagSpec {
        id: FlagId::Config,
        short: Some('K'),
        long: Some("config"),
        kind: FlagKind::Value,
    },
    FlagSpec {
        id: FlagId::Next,
        short: Some(':'),
        long: Some("next"),
        kind: FlagKind::Bool,
    },
    FlagSpec {
        id: FlagId::Form,
        short: Some('F'),
        long: Some("form"),
        kind: FlagKind::MultiValue,
    },
    FlagSpec {
        id: FlagId::FormString,
        short: None,
        long: Some("form-string"),
        kind: FlagKind::MultiValue,
    },
    // Client-TLS material. Curl ignores all but the last occurrence of
    // each, so these are FlagKind::Value (not MultiValue).
    FlagSpec {
        id: FlagId::Cert,
        short: Some('E'),
        long: Some("cert"),
        kind: FlagKind::Value,
    },
    FlagSpec {
        id: FlagId::Key,
        short: None,
        long: Some("key"),
        kind: FlagKind::Value,
    },
    FlagSpec {
        id: FlagId::CertType,
        short: None,
        long: Some("cert-type"),
        kind: FlagKind::Value,
    },
    FlagSpec {
        id: FlagId::KeyType,
        short: None,
        long: Some("key-type"),
        kind: FlagKind::Value,
    },
    FlagSpec {
        id: FlagId::Pass,
        short: None,
        long: Some("pass"),
        kind: FlagKind::Value,
    },
    FlagSpec {
        id: FlagId::Pubkey,
        short: None,
        long: Some("pubkey"),
        kind: FlagKind::Value,
    },
    FlagSpec {
        id: FlagId::Engine,
        short: None,
        long: Some("engine"),
        kind: FlagKind::Value,
    },
    // Cookie I/O. `-b` accepts inline `key=value` pairs OR `@file` to
    // read a Netscape-format cookie file; we model the variant in
    // state.rs. `-c` writes the in-memory cookie jar to disk; only
    // the most-recent occurrence wins, hence `Value` not `MultiValue`.
    FlagSpec {
        id: FlagId::Cookie,
        short: Some('b'),
        long: Some("cookie"),
        kind: FlagKind::MultiValue,
    },
    FlagSpec {
        id: FlagId::CookieJar,
        short: Some('c'),
        long: Some("cookie-jar"),
        kind: FlagKind::Value,
    },
    // Diagnostic outputs. All single-occurrence-wins (last value
    // overrides earlier ones), so FlagKind::Value rather than
    // MultiValue. Path semantics + --trace / --dump-header special
    // sentinels (`-` / `%`) are handled in state.rs.
    FlagSpec {
        id: FlagId::DumpHeader,
        short: Some('D'),
        long: Some("dump-header"),
        kind: FlagKind::Value,
    },
    FlagSpec {
        id: FlagId::Trace,
        short: None,
        long: Some("trace"),
        kind: FlagKind::Value,
    },
    FlagSpec {
        id: FlagId::TraceAscii,
        short: None,
        long: Some("trace-ascii"),
        kind: FlagKind::Value,
    },
    FlagSpec {
        id: FlagId::EtagSave,
        short: None,
        long: Some("etag-save"),
        kind: FlagKind::Value,
    },
    FlagSpec {
        id: FlagId::EtagCompare,
        short: None,
        long: Some("etag-compare"),
        kind: FlagKind::Value,
    },
    FlagSpec {
        id: FlagId::WriteOut,
        short: Some('w'),
        long: Some("write-out"),
        kind: FlagKind::Value,
    },
    long_only(FlagId::UrlFlag, "url", FlagKind::MultiValue),
    long_only(FlagId::Json, "json", FlagKind::MultiValue),
    long_only(FlagId::Oauth2Bearer, "oauth2-bearer", FlagKind::Value),
    long_only(FlagId::AwsSigv4, "aws-sigv4", FlagKind::Value),
    long_only(FlagId::NetrcFile, "netrc-file", FlagKind::Value),
    long_only(FlagId::NetrcOptional, "netrc-optional", FlagKind::Bool),
    long_only(FlagId::RemoteNameAll, "remote-name-all", FlagKind::Bool),
    long_only(
        FlagId::AbstractUnixSocket,
        "abstract-unix-socket",
        FlagKind::Value,
    ),
    long_only(FlagId::ProxyCert, "proxy-cert", FlagKind::Value),
    long_only(FlagId::Location, "follow", FlagKind::Bool),
    long_only(FlagId::ReadFile, "knownhosts", FlagKind::Value),
    long_only(FlagId::OutNull, "out-null", FlagKind::Bool),
    long_only(FlagId::ReadWriteFile, "ssl-sessions", FlagKind::Value),
    long_only(FlagId::Unsupported, "dump-ca-embed", FlagKind::Bool),
    long_only(FlagId::Unsupported, "tls-earlydata", FlagKind::Bool),
    long_only(FlagId::DestOverride, "connect-to", FlagKind::MultiValue),
    long_only(FlagId::DestOverride, "doh-url", FlagKind::Value),
    long_only(FlagId::DestOverride, "dns-servers", FlagKind::Value),
    long_only(FlagId::ProxyHostPort, "socks4", FlagKind::Value),
    long_only(FlagId::ProxyHostPort, "socks4a", FlagKind::Value),
    long_only(FlagId::ProxyHostPort, "socks5", FlagKind::Value),
    long_only(FlagId::ProxyHostPort, "socks5-hostname", FlagKind::Value),
    long_only(FlagId::ProxyHostPort, "proxy1.0", FlagKind::Value),
    long_only(FlagId::ReadFile, "capath", FlagKind::Value),
    long_only(FlagId::ReadFile, "crlfile", FlagKind::Value),
    long_only(FlagId::ReadFile, "proxy-cacert", FlagKind::Value),
    long_only(FlagId::ReadFile, "proxy-key", FlagKind::Value),
    long_only(FlagId::ReadFile, "proxy-crlfile", FlagKind::Value),
    long_only(FlagId::ReadFile, "proxy-capath", FlagKind::Value),
    long_only(FlagId::ReadFile, "random-file", FlagKind::Value),
    long_only(FlagId::WriteFile, "stderr", FlagKind::Value),
    long_only(FlagId::WriteFile, "libcurl", FlagKind::Value),
    long_only(FlagId::WriteFile, "hsts", FlagKind::Value),
    long_only(FlagId::WriteFile, "alt-svc", FlagKind::Value),
    long_only(FlagId::Unsupported, "url-query", FlagKind::MultiValue),
    long_only(FlagId::Unsupported, "variable", FlagKind::MultiValue),
    long_only(FlagId::Unsupported, "request-target", FlagKind::Value),
    long_only(FlagId::Unsupported, "preproxy", FlagKind::Value),
    long_only(FlagId::Unsupported, "expand-url", FlagKind::Value),
    long_only(FlagId::Unsupported, "expand-data", FlagKind::MultiValue),
    long_only(FlagId::Unsupported, "expand-json", FlagKind::MultiValue),
    long_only(FlagId::Unsupported, "expand-header", FlagKind::MultiValue),
    long_only(FlagId::Unsupported, "expand-request", FlagKind::Value),
    long_only(FlagId::Unsupported, "expand-output", FlagKind::Value),
    long_only(FlagId::Unsupported, "expand-proxy", FlagKind::Value),
    long_only(FlagId::Unsupported, "expand-cookie", FlagKind::MultiValue),
    long_only(FlagId::Unsupported, "expand-cookie-jar", FlagKind::Value),
    long_only(FlagId::Unsupported, "expand-dump-header", FlagKind::Value),
    long_only(FlagId::Unsupported, "expand-etag-compare", FlagKind::Value),
    long_only(FlagId::Unsupported, "expand-etag-save", FlagKind::Value),
    long_only(FlagId::Unsupported, "expand-form", FlagKind::MultiValue),
    long_only(FlagId::Unsupported, "expand-user", FlagKind::Value),
    long_only(FlagId::Unsupported, "expand-unix-socket", FlagKind::Value),
    long_only(FlagId::Unsupported, "expand-write-out", FlagKind::Value),
    // Value-taking flags with no vetting meaning (timeouts, TLS tuning,
    // protocol options, credentials we never render). Consumed so their
    // values cannot leak into the positional URL.
    ignored(Some('m'), "max-time"),
    ignored(None, "connect-timeout"),
    ignored(None, "retry"),
    ignored(None, "retry-delay"),
    ignored(None, "retry-max-time"),
    ignored(None, "limit-rate"),
    ignored(Some('y'), "speed-time"),
    ignored(Some('Y'), "speed-limit"),
    ignored(None, "max-filesize"),
    ignored(None, "max-redirs"),
    ignored(Some('e'), "referer"),
    ignored(Some('r'), "range"),
    ignored(Some('z'), "time-cond"),
    ignored(Some('C'), "continue-at"),
    ignored(Some('Q'), "quote"),
    ignored(Some('P'), "ftp-port"),
    ignored(Some('U'), "proxy-user"),
    ignored(None, "proxy-header"),
    ignored(None, "interface"),
    ignored(None, "ip-tos"),
    ignored(None, "vlan-priority"),
    ignored(None, "expect100-timeout"),
    ignored(None, "keepalive-time"),
    ignored(None, "keepalive-cnt"),
    ignored(None, "happy-eyeballs-timeout-ms"),
    ignored(None, "local-port"),
    ignored(None, "parallel-max"),
    ignored(None, "parallel-max-host"),
    ignored(None, "rate"),
    ignored(None, "tftp-blksize"),
    ignored(Some('t'), "telnet-option"),
    ignored(None, "ciphers"),
    ignored(None, "tls13-ciphers"),
    ignored(None, "curves"),
    ignored(None, "ech"),
    ignored(None, "sigalgs"),
    ignored(None, "tls-max"),
    ignored(None, "tlsuser"),
    ignored(None, "tlspassword"),
    ignored(None, "tlsauthtype"),
    ignored(None, "proxy-pass"),
    ignored(None, "proxy-tlsuser"),
    ignored(None, "proxy-tlspassword"),
    ignored(None, "proxy-tlsauthtype"),
    ignored(None, "proxy-ciphers"),
    ignored(None, "proxy-tls13-ciphers"),
    ignored(None, "proxy-service-name"),
    ignored(None, "service-name"),
    ignored(None, "delegation"),
    ignored(None, "krb"),
    ignored(None, "hostpubmd5"),
    ignored(None, "hostpubsha256"),
    ignored(None, "pinnedpubkey"),
    ignored(None, "proxy-pinnedpubkey"),
    ignored(None, "proxy-cert-type"),
    ignored(None, "proxy-key-type"),
    ignored(None, "ftp-account"),
    ignored(None, "ftp-alternative-to-user"),
    ignored(None, "ftp-method"),
    ignored(None, "ftp-ssl-ccc-mode"),
    ignored(None, "login-options"),
    ignored(None, "sasl-authzid"),
    ignored(None, "mail-auth"),
    ignored(None, "mail-from"),
    ignored(None, "mail-rcpt"),
    ignored(None, "upload-flags"),
    ignored(None, "haproxy-clientip"),
    ignored(None, "proto"),
    // `--proto-default` changes the scheme of schemeless URLs, so it
    // cannot be ignored while the parser only models HTTP(S) requests.
    long_only(FlagId::Unsupported, "proto-default", FlagKind::Value),
    ignored(None, "proto-redir"),
    ignored(None, "socks5-gssapi-service"),
    ignored(None, "dns-interface"),
    ignored(None, "dns-ipv4-addr"),
    ignored(None, "dns-ipv6-addr"),
    ignored(None, "noproxy"),
    ignored(None, "create-file-mode"),
    ignored(None, "trace-config"),
    ignored(None, "egd-file"),
    // Presence-only flags with no vetting meaning.
    ignored_bool(None, "anyauth"),
    ignored_bool(Some('a'), "append"),
    ignored_bool(None, "basic"),
    ignored_bool(None, "ca-native"),
    ignored_bool(None, "cert-status"),
    ignored_bool(None, "compressed"),
    ignored_bool(None, "compressed-ssh"),
    ignored_bool(None, "crlf"),
    ignored_bool(None, "digest"),
    ignored_bool(Some('q'), "disable"),
    ignored_bool(None, "disable-eprt"),
    ignored_bool(None, "disable-epsv"),
    ignored_bool(None, "disallow-username-in-url"),
    ignored_bool(None, "doh-cert-status"),
    ignored_bool(None, "fail-early"),
    ignored_bool(None, "false-start"),
    ignored_bool(None, "form-escape"),
    ignored_bool(None, "ftp-create-dirs"),
    ignored_bool(None, "ftp-pasv"),
    ignored_bool(None, "ftp-pret"),
    ignored_bool(None, "ftp-skip-pasv-ip"),
    ignored_bool(None, "ftp-ssl-ccc"),
    ignored_bool(None, "ftp-ssl-control"),
    ignored_bool(Some('g'), "globoff"),
    ignored_bool(None, "haproxy-protocol"),
    ignored_bool(None, "http0.9"),
    ignored_bool(Some('0'), "http1.0"),
    ignored_bool(None, "http1.1"),
    ignored_bool(None, "http2"),
    ignored_bool(None, "http2-prior-knowledge"),
    ignored_bool(None, "http3"),
    ignored_bool(None, "http3-only"),
    ignored_bool(None, "ignore-content-length"),
    ignored_bool(Some('i'), "include"),
    ignored_bool(Some('i'), "show-headers"),
    ignored_bool(Some('4'), "ipv4"),
    ignored_bool(Some('6'), "ipv6"),
    ignored_bool(Some('j'), "junk-session-cookies"),
    ignored_bool(Some('l'), "list-only"),
    ignored_bool(None, "mail-rcpt-allowfails"),
    ignored_bool(None, "mptcp"),
    ignored_bool(None, "negotiate"),
    ignored_bool(None, "no-alpn"),
    ignored_bool(Some('N'), "no-buffer"),
    ignored_bool(None, "no-keepalive"),
    ignored_bool(None, "no-npn"),
    ignored_bool(None, "no-progress-meter"),
    ignored_bool(None, "no-sessionid"),
    ignored_bool(None, "ntlm"),
    ignored_bool(None, "ntlm-wb"),
    ignored_bool(Some('Z'), "parallel"),
    ignored_bool(None, "parallel-immediate"),
    ignored_bool(None, "path-as-is"),
    ignored_bool(None, "post301"),
    ignored_bool(None, "post302"),
    ignored_bool(None, "post303"),
    ignored_bool(None, "proxy-anyauth"),
    ignored_bool(None, "proxy-basic"),
    ignored_bool(None, "proxy-ca-native"),
    ignored_bool(None, "proxy-digest"),
    ignored_bool(None, "proxy-http2"),
    ignored_bool(None, "proxy-negotiate"),
    ignored_bool(None, "proxy-ntlm"),
    ignored_bool(None, "proxy-ssl-allow-beast"),
    ignored_bool(None, "proxy-ssl-auto-client-cert"),
    ignored_bool(None, "proxy-tlsv1"),
    ignored_bool(Some('p'), "proxytunnel"),
    ignored_bool(None, "raw"),
    ignored_bool(Some('R'), "remote-time"),
    ignored_bool(None, "remove-on-error"),
    ignored_bool(None, "retry-all-errors"),
    ignored_bool(None, "retry-connrefused"),
    ignored_bool(None, "sasl-ir"),
    ignored_bool(None, "skip-existing"),
    ignored_bool(None, "socks5-basic"),
    ignored_bool(None, "socks5-gssapi"),
    ignored_bool(None, "socks5-gssapi-nec"),
    ignored_bool(None, "ssl"),
    ignored_bool(None, "ssl-allow-beast"),
    ignored_bool(None, "ssl-auto-client-cert"),
    ignored_bool(None, "ssl-no-revoke"),
    ignored_bool(None, "ssl-reqd"),
    ignored_bool(None, "ssl-revoke-best-effort"),
    ignored_bool(Some('2'), "sslv2"),
    ignored_bool(Some('3'), "sslv3"),
    ignored_bool(None, "styled-output"),
    ignored_bool(None, "suppress-connect-headers"),
    ignored_bool(None, "tcp-fastopen"),
    ignored_bool(None, "tcp-nodelay"),
    ignored_bool(None, "tftp-no-options"),
    ignored_bool(Some('1'), "tlsv1"),
    ignored_bool(None, "tlsv1.0"),
    ignored_bool(None, "tlsv1.1"),
    ignored_bool(None, "tlsv1.2"),
    ignored_bool(None, "tlsv1.3"),
    ignored_bool(None, "tr-encoding"),
    ignored_bool(None, "trace-ids"),
    ignored_bool(None, "trace-time"),
    ignored_bool(Some('B'), "use-ascii"),
    ignored_bool(None, "xattr"),
    long_only(FlagId::Insecure, "proxy-insecure", FlagKind::Bool),
    long_only(FlagId::Insecure, "doh-insecure", FlagKind::Bool),
    long_only(FlagId::Fail, "fail-with-body", FlagKind::Bool),
    long_only(FlagId::DestOverride, "ipfs-gateway", FlagKind::Value),
    FlagSpec {
        id: FlagId::Unsupported,
        short: Some('h'),
        long: Some("help"),
        kind: FlagKind::Value,
    },
    FlagSpec {
        id: FlagId::Unsupported,
        short: Some('V'),
        long: Some("version"),
        kind: FlagKind::Bool,
    },
    FlagSpec {
        id: FlagId::Unsupported,
        short: Some('M'),
        long: Some("manual"),
        kind: FlagKind::Bool,
    },
    long_only(FlagId::Unsupported, "metalink", FlagKind::Bool),
    long_only(FlagId::Unsupported, "location-trusted", FlagKind::Bool),
];

pub fn lookup_long(name: &str) -> Option<&'static FlagSpec> {
    FLAG_SPECS.iter().find(|s| s.long == Some(name))
}

/// Resolve a long flag name as curl does: exact match first, then a
/// unique prefix of any long name.
pub fn resolve_long(name: &str) -> Result<&'static FlagSpec, ParseError> {
    if let Some(spec) = lookup_long(name) {
        return Ok(spec);
    }
    let mut candidates = FLAG_SPECS.iter().filter(|s| {
        s.long
            .is_some_and(|l| !name.is_empty() && l.starts_with(name))
    });
    match (candidates.next(), candidates.next()) {
        (Some(spec), None) => Ok(spec),
        (None, _) => Err(ParseError::UnknownArgument(format!("--{name}"))),
        (Some(first), Some(second)) => {
            let names: Vec<String> = [first, second]
                .into_iter()
                .chain(candidates)
                .filter_map(|s| s.long.map(|l| format!("--{l}")))
                .collect();
            Err(ParseError::Other(format!(
                "ambiguous flag --{name}: matches {}",
                names.join(", ")
            )))
        }
    }
}

pub fn lookup_short(c: char) -> Option<&'static FlagSpec> {
    FLAG_SPECS.iter().find(|s| s.short == Some(c))
}

/// One token emitted by [`tokenise`]. Captures everything the state
/// collector needs to know about a single argv slot (or pair of slots,
/// when a value flag consumed the next slot for its value).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Token {
    Known {
        spec: &'static FlagSpec,
        /// `Some` for Value/MultiValue flags; `None` for Bool flags.
        value: Option<String>,
    },
    /// Anything not starting with `-`, plus everything after `--`.
    Positional(String),
}

/// Walk an argv slice (already with `argv[0]` stripped) and emit one
/// [`Token`] per flag / positional. Errors on an unknown or ambiguous
/// flag, or a Value / MultiValue flag with no following argv slot.
pub fn tokenise(argv: &[String]) -> Result<Vec<Token>, ParseError> {
    let mut out = Vec::with_capacity(argv.len());
    let mut i = 0;
    let mut after_dashdash = false;
    while i < argv.len() {
        let tok = &argv[i];
        if after_dashdash {
            out.push(Token::Positional(tok.clone()));
            i += 1;
            continue;
        }
        if tok == "--" {
            after_dashdash = true;
            i += 1;
            continue;
        }
        if let Some(rest) = tok.strip_prefix("--") {
            let (name, embedded) = match rest.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (rest, None),
            };
            let spec = resolve_long(name)?;
            match spec.kind {
                FlagKind::Bool => {
                    if embedded.is_some() {
                        return Err(ParseError::Other(format!(
                            "flag --{name} does not take a value"
                        )));
                    }
                    out.push(Token::Known { spec, value: None });
                }
                FlagKind::Value | FlagKind::MultiValue => {
                    let value = match embedded {
                        Some(v) => v,
                        None => {
                            i += 1;
                            argv.get(i)
                                .cloned()
                                .ok_or_else(|| ParseError::MissingArgument(format!("--{name}")))?
                        }
                    };
                    out.push(Token::Known {
                        spec,
                        value: Some(value),
                    });
                }
            }
            i += 1;
            continue;
        }
        if let Some(rest) = tok.strip_prefix('-') {
            // Bare `-` is a positional (curl uses it for stdin).
            if rest.is_empty() {
                out.push(Token::Positional(tok.clone()));
                i += 1;
                continue;
            }
            // Walk the cluster (`-kL`, `-sm10`, `-so file`, `-Xfoo`).
            // A value-taking flag ends the cluster: its value is the rest
            // of the token, or the next argv slot when nothing remains.
            for (pos, c) in rest.char_indices() {
                let spec =
                    lookup_short(c).ok_or_else(|| ParseError::UnknownArgument(format!("-{c}")))?;
                if spec.kind == FlagKind::Bool {
                    out.push(Token::Known { spec, value: None });
                    continue;
                }
                let attached = &rest[pos + c.len_utf8()..];
                let value = if attached.is_empty() {
                    i += 1;
                    argv.get(i)
                        .cloned()
                        .ok_or_else(|| ParseError::MissingArgument(format!("-{c}")))?
                } else {
                    attached.to_string()
                };
                out.push(Token::Known {
                    spec,
                    value: Some(value),
                });
                break;
            }
            i += 1;
            continue;
        }
        out.push(Token::Positional(tok.clone()));
        i += 1;
    }
    Ok(out)
}

#[cfg(test)]
#[path = "../../tests/parsers_curl_flags.rs"]
mod tests;
