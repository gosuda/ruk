//! Git-compatible command interpreter for the `ruk` executable.
//!
//! This module owns argv parsing in the `git.c` tradition (verb first, global
//! options before the verb, `ruk <verb> --help` rewriting) and the shared
//! per-command context over the native store. Every verb is a separate
//! function in one `verbs_*` module; [`dispatch`] maps the 128 advertised
//! names to those functions the way `git.c`'s `commands[]` table maps names
//! to `cmd_*` entry points.
//!
//! State layout in the native store (see [`state`] for the exact key
//! discipline):
//!
//! * `HEAD` is a workspace field ([`ruk_core::workspace::HeadRef`]) held in
//!   the CLI workspace row, resolved through the ref namespace on demand.
//!   `HEAD` is never a `Refs` entry (`refdata` documents it out of that
//!   namespace).
//! * The index is stage rows in `WsIndex` plus the workspace row's own
//!   `index_generation`, bumped in the one transaction that writes the rows.
//! * Config, remotes-as-config, sequencer records, and stash slots are fact
//!   records (`Pins`), never parsed text.
//!
//! Oracle anchors: `git/git.c` (`handle_options`, `handle_builtin`,
//! `commands[]`) and `git/builtin/<verb>.c` per verb, named in each
//! `verbs_*` header and in `STATUS.md`.

pub(crate) mod coordinator;
pub(crate) mod dispatch;
pub(crate) mod rename;
pub(crate) mod state;
pub(crate) mod tree;
pub(crate) mod verbs_bisect;
pub(crate) mod verbs_blame;
pub(crate) mod verbs_branch;
pub(crate) mod verbs_bundle;
pub(crate) mod verbs_fastio;
pub(crate) mod verbs_grep;
pub(crate) mod verbs_history;
pub(crate) mod verbs_hooks;
pub(crate) mod verbs_maintenance;
pub(crate) mod verbs_merge_plumbing;
pub(crate) mod verbs_meta;
pub(crate) mod verbs_misc;
pub(crate) mod verbs_notes;
pub(crate) mod verbs_objects;
pub(crate) mod verbs_patch;
pub(crate) mod verbs_remote_helper;
pub(crate) mod verbs_repo;
pub(crate) mod verbs_sparse;
pub(crate) mod verbs_stage;
pub(crate) mod verbs_submodule;
pub(crate) mod verbs_transport;
pub(crate) mod verbs_worktree;
pub(crate) mod worktree_clone;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::io::Read as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use ruk_core::ids::HashKind;
use ruk_core::store::{PreparationBudget, Store};
use ruk_git::GitError;

/// Snapshot of the process environment one command runs against.
///
/// Carrying the environment as a value keeps every verb testable without
/// touching the real process, the same reason `git.c` threads explicit
/// option state instead of reading globals at each call site.
#[derive(Clone, Debug)]
pub(crate) struct CliEnv {
    /// Process variables (`GIT_DIR`, `GIT_AUTHOR_*`, ...).
    pub(crate) vars: HashMap<String, String>,
    /// Working directory the command starts in.
    pub(crate) cwd: PathBuf,
    /// Captured standard input for verbs reading stdin. `None` reads the
    /// live process stdin; the IPC daemon sets `Some` so verbs run without
    /// touching the daemon's own descriptors.
    pub(crate) stdin: Option<Vec<u8>>,
}

impl CliEnv {
    /// Captures the live process environment.
    #[must_use]
    pub(crate) fn capture() -> Self {
        Self {
            vars: std::env::vars().collect(),
            cwd: std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            stdin: None,
        }
    }

    /// Reads one variable, exactly like `getenv`.
    #[must_use]
    pub(crate) fn get(&self, name: &str) -> Option<&str> {
        self.vars.get(name).map(String::as_str)
    }
}

/// Shared per-command context: the open store and its roots.
///
/// `root` holds `.ruk/`; `file_base` is where worktree files are read and
/// written (`--work-tree` moves it, like `git --work-tree`). A bare
/// repository refuses worktree verbs the way Git does. `init` and `clone`
/// open their own stores; `hash-object` reads an existing repository's
/// format header and opens its store only when writing.
pub(crate) struct Ctx {
    /// The open native store, when the verb needs a repository.
    pub(crate) store: Option<Store>,
    /// Repository root holding `.ruk/`, or the working directory.
    pub(crate) root: PathBuf,
    /// Base directory for worktree file access.
    pub(crate) file_base: PathBuf,
    /// Object format of the selected repository.
    pub(crate) kind: Option<HashKind>,
    /// Process environment snapshot.
    pub(crate) env: CliEnv,
    /// Bare repository: no worktree verbs.
    pub(crate) bare: bool,
    /// `-c` / `--config-env` overrides, in order given.
    pub(crate) cli_config: Vec<(String, String)>,
    /// Advisory bytes for standard error (e.g. `Switched to branch ...`),
    /// kept off the stdout return the way git splits its descriptors.
    pub(crate) stderr: Vec<u8>,
    /// The egress policy every network dial this command opens must
    /// satisfy: default-deny, with loopback allowed in the test harness.
    pub(crate) egress: ruk_git::transport::net::EgressPolicy,
}

impl Ctx {
    /// Borrows the open store, refusing when no repository was discovered.
    pub(crate) fn store(&self) -> Result<&Store, GitError> {
        self.store.as_ref().ok_or_else(|| GitError::Invalid {
            detail: "not a ruk repository".to_owned(),
        })
    }

    /// Reads the repository object format.
    pub(crate) fn kind(&self) -> Result<HashKind, GitError> {
        self.kind.ok_or_else(|| GitError::Invalid {
            detail: "not a ruk repository".to_owned(),
        })
    }
    /// Reads config with `-c` overrides winning over stored records.
    #[must_use]
    pub(crate) fn config_get(&self, name: &str) -> Option<String> {
        for (key, value) in self.cli_config.iter().rev() {
            if key == name {
                return Some(value.clone());
            }
        }
        self.store
            .as_ref()
            .and_then(|store| state::config_read(store, name).ok().flatten())
    }

    /// Queues advisory bytes for standard error, the way `checkout` and
    /// `switch` report branch moves off the stdout channel.
    pub(crate) fn emit_stderr(&mut self, text: &[u8]) {
        self.stderr.extend_from_slice(text);
    }

    /// Refuses worktree verbs on bare repositories.
    pub(crate) fn require_worktree(&self) -> Result<(), GitError> {
        if self.bare {
            return Err(GitError::Invalid {
                detail: "this operation cannot run in a bare repository".to_owned(),
            });
        }
        Ok(())
    }
}

/// One parsed global option before the verb, mirroring the subset of
/// `git.c:handle_options` this interpreter honors.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Global {
    ChangeDir(PathBuf),
    Define(String, String),
    GitDir(PathBuf),
    WorkTree(PathBuf),
    Bare,
}

/// Entry point for git-compatible argv handling.
///
/// `argv[0]` is the program name and is skipped, as in `git.c:main`.
/// `--help` and `--version` short-circuit before repository discovery, also
/// as in `git.c`. Every failure maps to its native exit status through
/// [`GitError::exit_code`].
/// The captured output of one interpreter run, for callers that cannot use
/// the process descriptors (the IPC daemon serves command streams on its
/// socket and must return bytes, not write the daemon's stdout).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CliOutcome {
    /// Bytes for standard output; empty when the verb prints nothing.
    pub(crate) stdout: Vec<u8>,
    /// Bytes for standard error; empty on success.
    pub(crate) stderr: Vec<u8>,
    /// Native process exit status: zero on success.
    pub(crate) code: u8,
}

/// Runs one argv against `env` without touching process descriptors.
///
/// Success carries the verb's stdout bytes with code zero; failure renders
/// the same `ruk: {err}` line [`run`] would print, with the error's native
/// exit status.
pub(crate) fn run_captured(
    argv: Vec<String>,
    env: CliEnv,
    egress: ruk_git::transport::net::EgressPolicy,
) -> CliOutcome {
    let secrets = captured_secrets(&argv, &env);
    let scrub = |bytes: &[u8]| {
        ruk_git::transport::credentials::scrub_userinfo_bytes(
            &ruk_git::transport::credentials::scrub_secrets(bytes, &secrets),
        )
    };
    match run_inner(&argv, env, egress) {
        Ok((stdout, stderr)) => CliOutcome {
            stdout,
            stderr: scrub(&stderr),
            code: 0,
        },
        Err(err) => CliOutcome {
            stdout: Vec::new(),
            stderr: scrub(format!("ruk: {err}\n").as_bytes()),
            code: err.exit_code(),
        },
    }
}

/// The injected credential a captured invocation carries on `--auth-stdin`,
/// read from its captured stdin, so its output can be scrubbed.
fn captured_secrets(argv: &[String], env: &CliEnv) -> Vec<String> {
    if !argv.iter().any(|arg| arg == "--auth-stdin") {
        return Vec::new();
    }
    let Some(bytes) = env.stdin.as_deref() else {
        return Vec::new();
    };
    match sonic_rs::from_slice::<ruk_git::transport::credentials::TransportAuth>(bytes) {
        Ok(auth) => vec![auth.credential],
        Err(_) => Vec::new(),
    }
}

/// Reads standard input bytes for `env`: the captured buffer when the
/// caller supplied one, else the live process stdin.
pub(crate) fn read_stdin_bytes(env: &CliEnv) -> Result<Vec<u8>, GitError> {
    if let Some(bytes) = env.stdin.as_deref() {
        return Ok(bytes.to_vec());
    }
    let mut buf = Vec::new();
    std::io::stdin()
        .read_to_end(&mut buf)
        .map_err(|err| GitError::Io {
            detail: format!("reading stdin: {err}"),
        })?;
    Ok(buf)
}

/// Reads standard input as text, tolerating non-UTF-8 bytes the way a
/// byte-oriented daemon transport must.
pub(crate) fn read_stdin_text(env: &CliEnv) -> Result<String, GitError> {
    Ok(String::from_utf8_lossy(&read_stdin_bytes(env)?).into_owned())
}

#[must_use]
pub(crate) fn run(argv: Vec<String>, env: CliEnv) -> ExitCode {
    let outcome = run_captured(
        argv,
        env,
        ruk_git::transport::net::EgressPolicy::deny_private(),
    );
    if !outcome.stdout.is_empty() {
        let stdout = std::io::stdout();
        let mut lock = stdout.lock();
        if lock.write_all(&outcome.stdout).is_err() || lock.flush().is_err() {
            return ExitCode::from(1);
        }
    }
    if !outcome.stderr.is_empty() {
        let stderr = std::io::stderr();
        let mut lock = stderr.lock();
        let scrubbed = ruk_git::transport::credentials::scrub_userinfo_bytes(&outcome.stderr);
        let _ = lock.write_all(&scrubbed);
    }
    ExitCode::from(outcome.code)
}

/// Server-side argv for the pack-protocol builtins (`upload-pack`,
/// `receive-pack`, `upload-archive`).
///
/// A remote `git` client spawns `git-upload-pack '<dir>'` on the server over
/// ssh, so when this binary is on PATH under that name (or a symlink of that
/// name) argv[0]'s basename carries the verb — the same dashed-argv0
/// convention `git.c` handles before its builtin table. `ruk upload-pack
/// <dir>` from a shell rewrites the same way. Returns the argv `run_inner`
/// dispatches (program name, verb, verb args) when either shape matches,
/// else `None` so the caller falls through to the other dispatches.
#[must_use]
pub(crate) fn serve_argv(argv: &[String]) -> Option<Vec<String>> {
    if let Some(verb) = argv
        .first()
        .and_then(|arg0| Path::new(arg0).file_name())
        .and_then(|name| name.to_str())
        .and_then(serve_verb_for_dashed)
    {
        let mut rest = vec![argv[0].clone(), verb.to_owned()];
        rest.extend_from_slice(&argv[1..]);
        return Some(rest);
    }
    if argv.get(1).is_some_and(|verb| {
        matches!(
            verb.as_str(),
            "upload-pack" | "receive-pack" | "upload-archive"
        )
    }) {
        return Some(argv.to_vec());
    }
    None
}

/// Maps a dashed server name (`git-upload-pack`, the argv[0] ssh spawns) to
/// its verb. Anything else is not a server invocation.
fn serve_verb_for_dashed(name: &str) -> Option<&'static str> {
    match name {
        "git-upload-pack" => Some("upload-pack"),
        "git-receive-pack" => Some("receive-pack"),
        "git-upload-archive" => Some("upload-archive"),
        _ => None,
    }
}

/// Parses globals, discovers the repository, and dispatches the verb.
pub(crate) fn run_inner(
    argv: &[String],
    env: CliEnv,
    egress: ruk_git::transport::net::EgressPolicy,
) -> Result<(Vec<u8>, Vec<u8>), GitError> {
    let rest = argv.first().map_or(&[][..], |_| &argv[1.min(argv.len())..]);
    let (globals, verb, verb_args) = split_globals(rest)?;
    let mut env = env;
    let mut cli_config: Vec<(String, String)> = Vec::new();
    let mut git_dir: Option<PathBuf> = None;
    let mut work_tree: Option<PathBuf> = None;
    let mut bare = false;
    for global in globals {
        match global {
            Global::ChangeDir(dir) => {
                let dir = env.cwd.join(dir);
                if !dir.is_dir() {
                    return Err(GitError::Io {
                        detail: format!("cannot change to {}", dir.display()),
                    });
                }
                env.cwd = std::fs::canonicalize(&dir).map_err(|err| GitError::Io {
                    detail: format!("cannot change to {}: {err}", dir.display()),
                })?;
            }
            Global::Define(key, value) => cli_config.push((key, value)),
            Global::GitDir(dir) => git_dir = Some(dir),
            Global::WorkTree(dir) => work_tree = Some(dir),
            Global::Bare => bare = true,
        }
    }
    if let Some(value) = env.get("GIT_DIR").map(str::to_owned)
        && git_dir.is_none()
    {
        git_dir = Some(PathBuf::from(value));
    }
    env.cwd = std::path::absolute(&env.cwd).map_err(|err| GitError::Io {
        detail: format!("cannot resolve working directory: {err}"),
    })?;
    git_dir = git_dir.map(|dir| env.cwd.join(dir));
    work_tree = work_tree.map(|dir| env.cwd.join(dir));
    let Some(verb) = verb else {
        return Err(GitError::Invalid {
            detail: "no command given; see 'ruk help'".to_owned(),
        });
    };
    if verb == "--help" || verb == "-h" {
        return Ok((dispatch::help_text(None), Vec::new()));
    }
    if verb == "--version" || verb == "-v" {
        return Ok((dispatch::version_text(), Vec::new()));
    }
    // Hidden sidecar verb: `ruk coordinator <repo>` serves one repository's
    // commit lane. It stays out of the advertised table (and its count) the
    // way git keeps its dashed server commands off `git help`.
    if verb == "coordinator" {
        let mut ctx = open_ctx(env, git_dir, work_tree, bare, cli_config, false, egress)?;
        let stdout = coordinator::serve(&mut ctx, &verb_args)?;
        return Ok((stdout, std::mem::take(&mut ctx.stderr)));
    }
    let entry = dispatch::lookup(&verb).ok_or_else(|| GitError::Unsupported {
        command: verb.clone(),
    })?;
    let help = || (dispatch::help_text(Some(entry)), Vec::new());
    if verb_args.first().is_some_and(|arg| arg == "--help") {
        return Ok(help());
    }
    if entry.needs_repo && verb_args.iter().any(|arg| arg == "--help") {
        let mut probe = Ctx {
            store: None,
            root: env.cwd.clone(),
            file_base: work_tree.clone().unwrap_or_else(|| env.cwd.clone()),
            kind: None,
            env: env.clone(),
            bare,
            cli_config: cli_config.clone(),
            stderr: Vec::new(),
            egress: egress.clone(),
        };
        if matches!(
            (entry.run)(&mut probe, &verb_args),
            Err(GitError::HelpRequested)
        ) {
            return Ok(help());
        }
    }
    let hash_only = if entry.name == "hash-object" {
        match verbs_objects::hash_object_writes(&verb_args) {
            Ok(write) => !write,
            Err(GitError::HelpRequested) => return Ok(help()),
            Err(err) => return Err(err),
        }
    } else {
        false
    };
    let mut ctx = if hash_only {
        open_hash_ctx(env, git_dir, work_tree, bare, cli_config, egress)?
    } else {
        let needs_repo = entry.needs_repo || entry.name == "hash-object";
        open_ctx(
            env, git_dir, work_tree, bare, cli_config, needs_repo, egress,
        )?
    };
    match (entry.run)(&mut ctx, &verb_args) {
        Ok(stdout) => Ok((stdout, std::mem::take(&mut ctx.stderr))),
        Err(GitError::HelpRequested) => Ok(help()),
        Err(err) => Err(err),
    }
}

/// Parsed leading globals: collected options, the verb, and its arguments.
type SplitGlobals = (Vec<Global>, Option<String>, Vec<String>);

/// Splits leading global options from the verb and its arguments.
fn split_globals(rest: &[String]) -> Result<SplitGlobals, GitError> {
    let mut globals = Vec::new();
    let mut index = 0;
    while index < rest.len() {
        let arg = &rest[index];
        if arg == "-v" || arg == "--version" {
            return Ok((globals, Some("--version".to_owned()), Vec::new()));
        }
        if arg == "-h" || arg == "--help" {
            return Ok((globals, Some("--help".to_owned()), Vec::new()));
        }
        if arg == "-C" {
            index += 1;
            let dir = rest.get(index).ok_or_else(|| GitError::Invalid {
                detail: "option -C requires a path".to_owned(),
            })?;
            globals.push(Global::ChangeDir(PathBuf::from(dir)));
        } else if arg == "-c" {
            index += 1;
            let pair = rest.get(index).ok_or_else(|| GitError::Invalid {
                detail: "option -c requires name=value".to_owned(),
            })?;
            let (key, value) = parse_config_pair(pair)?;
            globals.push(Global::Define(key, value));
        } else if arg == "--bare" {
            globals.push(Global::Bare);
        } else if arg == "-p"
            || arg == "--paginate"
            || arg == "-P"
            || arg == "--no-pager"
            || arg == "--no-replace-objects"
            || arg == "--no-lazy-fetch"
            || arg == "--no-optional-locks"
            || arg == "--no-advice"
        {
            let _ = arg;
        } else if arg == "--git-dir" || arg == "--work-tree" {
            index += 1;
            let path = rest.get(index).ok_or_else(|| GitError::Invalid {
                detail: format!("option {arg} requires a path"),
            })?;
            if arg == "--git-dir" {
                globals.push(Global::GitDir(PathBuf::from(path)));
            } else {
                globals.push(Global::WorkTree(PathBuf::from(path)));
            }
        } else if let Some(path) = prefixed_value(arg, "--git-dir=") {
            globals.push(Global::GitDir(PathBuf::from(path)));
        } else if let Some(path) = prefixed_value(arg, "--work-tree=") {
            globals.push(Global::WorkTree(PathBuf::from(path)));
        } else if arg == "--config-env" {
            index += 1;
            let pair = rest.get(index).ok_or_else(|| GitError::Invalid {
                detail: "option --config-env requires name=ENVVAR".to_owned(),
            })?;
            let (key, value) = parse_config_env(pair)?;
            globals.push(Global::Define(key, value));
        } else if arg.starts_with('-') && arg.len() > 1 {
            return Err(GitError::Unsupported {
                command: arg.clone(),
            });
        } else {
            let verb_args = rest[index + 1..].to_vec();
            return Ok((globals, Some(arg.clone()), verb_args));
        }
        index += 1;
    }
    Ok((globals, None, Vec::new()))
}

/// Splits the value off a `--name=value` token.
fn prefixed_value<'a>(arg: &'a str, prefix: &str) -> Option<&'a str> {
    arg.strip_prefix(prefix)
}

/// Parses `-c name=value` exactly: the first `=` separates the pair.
fn parse_config_pair(pair: &str) -> Result<(String, String), GitError> {
    pair.split_once('=')
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .ok_or_else(|| GitError::Invalid {
            detail: format!("bad config -c {pair:?}: want name=value"),
        })
}

/// Parses `--config-env name=ENVVAR` by reading the named variable now.
fn parse_config_env(pair: &str) -> Result<(String, String), GitError> {
    let (key, var) = pair.split_once('=').ok_or_else(|| GitError::Invalid {
        detail: format!("bad --config-env {pair:?}: want name=ENVVAR"),
    })?;
    std::env::var(var)
        .map(|value| (key.to_owned(), value))
        .map_err(|_| GitError::Invalid {
            detail: format!("config-env {var:?} is not set"),
        })
}

fn open_hash_ctx(
    env: CliEnv,
    git_dir: Option<PathBuf>,
    work_tree: Option<PathBuf>,
    bare: bool,
    cli_config: Vec<(String, String)>,
    egress: ruk_git::transport::net::EgressPolicy,
) -> Result<Ctx, GitError> {
    let root = if git_dir.is_some() {
        Some(find_root(&env.cwd, git_dir.as_deref(), bare)?)
    } else {
        discover_root(&env.cwd, bare)
    };
    if root.is_some()
        && let Some(work_tree) = &work_tree
        && !work_tree.is_dir()
    {
        return Err(GitError::Io {
            detail: format!("work tree {} is not a directory", work_tree.display()),
        });
    }
    let kind = if let Some(root) = &root {
        let path = root.join(".ruk").join(Store::format_file());
        let file = std::fs::File::open(&path).map_err(|err| GitError::Io {
            detail: format!("opening {}: {err}", path.display()),
        })?;
        let bytes = tree::read_bounded(file, 128)?;
        Some(Store::parses_format(&bytes).map_err(GitError::from)?.kind)
    } else {
        None
    };
    let root = root.unwrap_or_else(|| work_tree.clone().unwrap_or_else(|| env.cwd.clone()));
    let file_base = work_tree.unwrap_or_else(|| root.clone());
    Ok(Ctx {
        store: None,
        root,
        file_base,
        kind,
        env,
        bare,
        cli_config,
        stderr: Vec::new(),
        egress,
    })
}

/// Discovers the repository root and opens its store.
///
/// `--git-dir` names the `.ruk` directory itself (or the root holding it);
/// otherwise the search walks up from the working directory for `.ruk`,
/// the way `setup_git_directory` walks for `.git`.
fn open_ctx(
    env: CliEnv,
    git_dir: Option<PathBuf>,
    work_tree: Option<PathBuf>,
    bare: bool,
    cli_config: Vec<(String, String)>,
    needs_repo: bool,
    egress: ruk_git::transport::net::EgressPolicy,
) -> Result<Ctx, GitError> {
    let budget = || Arc::new(PreparationBudget::reference_defaults());
    if !needs_repo {
        let root = work_tree.clone().unwrap_or_else(|| env.cwd.clone());
        let file_base = work_tree.unwrap_or_else(|| root.clone());
        let store = git_dir
            .as_deref()
            .and_then(|dir| Store::open(&git_dir_root(dir).join(".ruk"), budget()).ok());
        let kind = store.as_ref().map(Store::hash_kind);
        return Ok(Ctx {
            store,
            root,
            file_base,
            kind,
            env,
            bare,
            cli_config,
            stderr: Vec::new(),
            egress,
        });
    }
    let root = find_root(&env.cwd, git_dir.as_deref(), bare)?;
    if let Some(work_tree) = &work_tree
        && !work_tree.is_dir()
    {
        return Err(GitError::Io {
            detail: format!("work tree {} is not a directory", work_tree.display()),
        });
    }
    let store = Store::open(&root.join(".ruk"), budget()).map_err(GitError::from)?;
    let kind = store.hash_kind();
    let file_base = work_tree.unwrap_or_else(|| root.clone());
    Ok(Ctx {
        store: Some(store),
        root,
        file_base,
        kind: Some(kind),
        env,
        bare,
        cli_config,
        stderr: Vec::new(),
        egress,
    })
}

/// Runs `ruk lfs-payload-sync`: a native subcommand that shares the
/// verb's store plumbing without entering the `git` compatibility table.
pub(crate) fn lfs_payload_sync_native(
    repo: PathBuf,
    from: Option<String>,
    upload: bool,
) -> Result<Vec<u8>, GitError> {
    let mut env = CliEnv::capture();
    env.cwd = repo;
    let mut ctx = open_ctx(
        env,
        None,
        None,
        false,
        Vec::new(),
        true,
        ruk_git::transport::net::EgressPolicy::deny_private(),
    )?;
    let mut args = from.map_or_else(Vec::new, |dir| vec!["--from".to_owned(), dir]);
    if upload {
        args.push("--upload".to_owned());
    }
    verbs_transport::lfs_payload_sync(&mut ctx, &args)
}

/// Opens a store for repo-optional verbs when one is already there.
#[expect(
    dead_code,
    reason = "no caller at this commit; retained for later changeset rows"
)]
fn open_existing(root: &Path, git_dir: &Option<PathBuf>) -> Result<Store, GitError> {
    let budget = Arc::new(PreparationBudget::reference_defaults());
    if let Some(dir) = git_dir {
        let root = git_dir_root(dir);
        return Store::open(&root.join(".ruk"), budget).map_err(GitError::from);
    }
    find_root(root, None, false)
        .and_then(|found| Store::open(&found.join(".ruk"), budget).map_err(GitError::from))
}

/// Maps a `--git-dir` path to the repository root it belongs to.
fn git_dir_root(dir: &Path) -> PathBuf {
    if dir.file_name().is_some_and(|name| name == ".ruk") {
        dir.parent()
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
    } else {
        dir.to_path_buf()
    }
}

/// Walks up from `start` for a directory holding `.ruk`.
fn find_root(start: &Path, git_dir: Option<&Path>, bare: bool) -> Result<PathBuf, GitError> {
    if let Some(dir) = git_dir {
        let root = git_dir_root(dir);
        if root.join(".ruk").is_dir() || dir.is_dir() {
            return Ok(root);
        }
        return Err(GitError::Invalid {
            detail: format!("not a ruk repository: {}", dir.display()),
        });
    }
    discover_root(start, bare).ok_or_else(|| GitError::Invalid {
        detail: if bare {
            "not a ruk repository".to_owned()
        } else {
            "not a ruk repository (no .ruk found upward)".to_owned()
        },
    })
}

fn discover_root(start: &Path, bare: bool) -> Option<PathBuf> {
    if bare {
        return start.join(".ruk").is_dir().then(|| start.to_path_buf());
    }
    start
        .ancestors()
        .find(|dir| dir.join(".ruk").is_dir())
        .map(Path::to_path_buf)
}

/// One flag declaration for [`collect`]: its long name, short alias, and
/// whether it consumes the following token, as `parse-options` knows per
/// builtin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FlagSpec {
    /// Long name without leading dashes.
    pub(crate) long: &'static str,
    /// Short alias, when the builtin offers one.
    pub(crate) short: Option<char>,
    /// The flag takes a value (`--flag=value` or `--flag value`).
    pub(crate) takes_value: bool,
}

/// Verbatim arguments collected against a spec: bare switches, valued
/// options, and positionals after `--`.
#[derive(Clone, Debug, Default)]
pub(crate) struct Collected {
    /// Flag name to its occurrences (`None` is a bare switch hit).
    pub(crate) present: HashMap<String, Vec<Option<String>>>,
    /// Non-flag arguments in order.
    pub(crate) positionals: Vec<String>,
}

impl Collected {
    /// Counts bare and valued hits of `name` together.
    #[must_use]
    pub(crate) fn count(&self, name: &str) -> usize {
        self.present.get(name).map_or(0, Vec::len)
    }

    /// Reports whether `name` was given at all.
    #[must_use]
    pub(crate) fn is_set(&self, name: &str) -> bool {
        self.count(name) > 0
    }

    /// Takes the single value of `name`, refusing repeats and bare hits.
    pub(crate) fn single(&self, name: &str) -> Result<Option<String>, GitError> {
        match self.present.get(name) {
            None => Ok(None),
            Some(values) => {
                if values.len() > 1 {
                    return Err(GitError::Invalid {
                        detail: format!("option --{name} given more than once"),
                    });
                }
                values[0].clone().map_or_else(
                    || {
                        Err(GitError::Invalid {
                            detail: format!("option --{name} requires a value"),
                        })
                    },
                    |value| Ok(Some(value)),
                )
            }
        }
    }

    /// Takes every value of a repeatable option, refusing bare hits.
    pub(crate) fn all(&self, name: &str) -> Result<Vec<String>, GitError> {
        match self.present.get(name) {
            None => Ok(Vec::new()),
            Some(values) => values
                .iter()
                .map(|value| {
                    value.clone().ok_or_else(|| GitError::Invalid {
                        detail: format!("option --{name} requires a value"),
                    })
                })
                .collect(),
        }
    }
}

/// Collects `args` against `specs`, stopping positionals at `--`.
pub(crate) fn collect(args: &[String], specs: &[FlagSpec]) -> Result<Collected, GitError> {
    let mut out = Collected::default();
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--" {
            out.positionals.extend_from_slice(&args[index + 1..]);
            return Ok(out);
        }
        if arg == "--help" {
            return Err(GitError::HelpRequested);
        }
        if arg.starts_with("--") {
            index = collect_long(args, index, specs, &mut out)?;
        } else if arg.starts_with('-') && arg.len() > 1 {
            index = collect_short(args, index, specs, &mut out)?;
        } else {
            out.positionals.push(arg.clone());
        }
        index += 1;
    }
    Ok(out)
}

/// Collects one `--long[=value]` token at `index`, returning `index`.
fn collect_long(
    args: &[String],
    index: usize,
    specs: &[FlagSpec],
    out: &mut Collected,
) -> Result<usize, GitError> {
    let token = &args[index][2..];
    let (name, inline) = token
        .split_once('=')
        .map_or((token, None), |(key, value)| (key, Some(value.to_owned())));
    let spec = specs
        .iter()
        .find(|spec| spec.long == name)
        .ok_or_else(|| GitError::Invalid {
            detail: format!("unknown option --{name}"),
        })?;
    if spec.takes_value {
        let had_inline = inline.is_some();
        let value = match inline {
            Some(inline) => inline,
            None => args
                .get(index + 1)
                .cloned()
                .ok_or_else(|| GitError::Invalid {
                    detail: format!("option --{name} requires a value"),
                })?,
        };
        out.present
            .entry(name.to_owned())
            .or_default()
            .push(Some(value));
        return Ok(if had_inline { index } else { index + 1 });
    }
    if inline.is_some() {
        return Err(GitError::Invalid {
            detail: format!("option --{name} takes no value"),
        });
    }
    out.present.entry(name.to_owned()).or_default().push(None);
    Ok(index)
}

/// Collects one `-x[value]` token at `index`, returning `index`.
fn collect_short(
    args: &[String],
    index: usize,
    specs: &[FlagSpec],
    out: &mut Collected,
) -> Result<usize, GitError> {
    let token = &args[index][1..];
    let mut chars = token.chars();
    let first = chars.next().ok_or_else(|| GitError::Invalid {
        detail: "bad option".to_owned(),
    })?;
    let spec = specs
        .iter()
        .find(|spec| spec.short == Some(first))
        .ok_or_else(|| GitError::Invalid {
            detail: format!("unknown option -{first}"),
        })?;
    if spec.takes_value {
        let rest: String = chars.collect();
        let (value, consumed) = if rest.is_empty() {
            (
                args.get(index + 1)
                    .cloned()
                    .ok_or_else(|| GitError::Invalid {
                        detail: format!("option -{first} requires a value"),
                    })?,
                true,
            )
        } else {
            (rest, false)
        };
        out.present
            .entry(spec.long.to_owned())
            .or_default()
            .push(Some(value));
        return Ok(if consumed { index + 1 } else { index });
    }
    if chars.next().is_some() {
        return Err(GitError::Invalid {
            detail: format!("unknown option group {}", args[index]),
        });
    }
    out.present
        .entry(spec.long.to_owned())
        .or_default()
        .push(None);
    Ok(index)
}

/// Renders bytes to stdout with a trailing newline when absent.
#[must_use]
pub(crate) fn line(mut bytes: Vec<u8>) -> Vec<u8> {
    if bytes.last() != Some(&b'\n') {
        bytes.push(b'\n');
    }
    bytes
}
