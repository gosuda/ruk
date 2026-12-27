//! COW clone behavior through the public `ruk git worktree add` seam.
//!
//! Invariant: for every regular file in the requested commit, the new
//! worktree holds exactly the committed bytes (never dirty primary bytes,
//! never a symlink target's bytes), as its own inode, so later edits on
//! either side stay on that side. Oracle: the literal committed bodies
//! written below, derived by hand. Negative control: cloning the dirty
//! primary bytes, sharing one inode, or dropping the empty file each turn
//! exactly one assertion red.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn ruk_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ruk"))
}

fn run(repo: &Path, args: &[&str]) -> (i32, String, String) {
    let mut cmd = Command::new(ruk_bin());
    cmd.arg("git")
        .arg("--git-dir")
        .arg(repo.join(".ruk"))
        .args(args)
        .current_dir(repo)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, value) in [
        ("GIT_AUTHOR_NAME", "Cow Test"),
        ("GIT_AUTHOR_EMAIL", "cow@test.invalid"),
        ("GIT_COMMITTER_NAME", "Cow Test"),
        ("GIT_COMMITTER_EMAIL", "cow@test.invalid"),
    ] {
        cmd.env(key, value);
    }
    let out = cmd.output().expect("spawn ruk");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn assert_ok(run_result: (i32, String, String), what: &str) {
    let (code, stdout, stderr) = run_result;
    assert_eq!(code, 0, "{what} failed: {stdout} {stderr}");
}

fn fresh_repo(tag: &str) -> PathBuf {
    let id = SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("ruk-cow-{tag}-{}-{id}", std::process::id()));
    if dir.exists() {
        std::fs::remove_dir_all(&dir).expect("clear stale repo");
    }
    std::fs::create_dir_all(&dir).expect("repo dir");
    assert_ok(run(&dir, &["init"]), "init");
    dir
}

#[cfg(unix)]
fn inode(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::metadata(path).expect("metadata").ino()
}

#[test]
fn dirty_primary_bytes_never_reach_worktree_and_edits_stay_isolated() {
    let root = fresh_repo("dirty");
    let wt = root.parent().expect("parent").join("ruk-cow-wt-dirty");
    if wt.exists() {
        std::fs::remove_dir_all(&wt).expect("clear stale worktree");
    }
    std::fs::write(root.join("a.txt"), b"committed\n").expect("write a");
    std::fs::write(root.join("zero.txt"), b"").expect("write zero");
    assert_ok(run(&root, &["add", "a.txt"]), "stage");
    assert_ok(run(&root, &["add", "zero.txt"]), "stage");
    assert_ok(run(&root, &["commit", "-m", "seed"]), "commit");
    #[cfg(unix)]
    std::os::unix::fs::symlink("a.txt", root.join("link.txt")).expect("symlink");
    #[cfg(unix)]
    {
        assert_ok(run(&root, &["add", "link.txt"]), "stage link");
        assert_ok(run(&root, &["commit", "-m", "link"]), "commit link");
    }
    std::fs::write(root.join("a.txt"), b"dirty\n").expect("dirty edit");

    assert_ok(
        run(
            &root,
            &["worktree", "add", wt.to_str().expect("utf8 wt"), "--detach"],
        ),
        "worktree add",
    );

    assert_eq!(
        std::fs::read(wt.join("a.txt")).expect("read wt a"),
        b"committed\n",
        "dirty primary bytes reached the worktree"
    );
    assert_eq!(
        std::fs::read(wt.join("zero.txt")).expect("read wt zero"),
        b"",
        "zero-byte committed file must exist empty"
    );
    #[cfg(unix)]
    {
        assert_ne!(
            inode(&wt.join("a.txt")),
            inode(&root.join("a.txt")),
            "worktree file must be its own inode, never a hardlink"
        );
        assert_eq!(
            std::fs::read_link(wt.join("link.txt")).expect("read wt link"),
            Path::new("a.txt")
        );
    }

    std::fs::write(root.join("a.txt"), b"primary-edit\n").expect("edit primary");
    assert_eq!(
        std::fs::read(wt.join("a.txt")).expect("read wt a after primary edit"),
        b"committed\n"
    );
    std::fs::write(wt.join("a.txt"), b"worktree-edit\n").expect("edit worktree");
    assert_eq!(
        std::fs::read(root.join("a.txt")).expect("read primary after wt edit"),
        b"primary-edit\n"
    );

    let _ = std::fs::remove_dir_all(&wt);
    let _ = std::fs::remove_dir_all(&root);
}
