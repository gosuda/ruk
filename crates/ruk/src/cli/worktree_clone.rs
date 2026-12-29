use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CowOutcome {
    Cloned,
    Fallback,
}

pub(crate) fn try_clone_cow(
    source_root: &Path,
    target_root: &Path,
    rel: &[u8],
    body: &[u8],
) -> CowOutcome {
    match try_clone_cow_inner(source_root, target_root, rel, body) {
        Ok(()) => CowOutcome::Cloned,
        Err(()) => CowOutcome::Fallback,
    }
}

#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "sparc", target_arch = "sparc64"))
))]
fn try_clone_cow_inner(
    source_root: &Path,
    target_root: &Path,
    rel: &[u8],
    body: &[u8],
) -> Result<(), ()> {
    use rustix::fd::AsFd as _;
    use rustix::fs::{Mode, OFlags, ResolveFlags, fstat, open, openat2};
    use std::os::unix::ffi::OsStrExt as _;

    if body.is_empty() || !valid_relative(rel) {
        return Err(());
    }
    let rel_path = Path::new(std::ffi::OsStr::from_bytes(rel));

    let source_root_fd = open(
        source_root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| ())?;
    let src_fd = openat2(
        source_root_fd.as_fd(),
        rel_path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
    )
    .map_err(|_| ())?;

    let src_stat = fstat(&src_fd).map_err(|_| ())?;
    if src_stat.st_mode & 0o170_000 != 0o100_000 {
        return Err(());
    }
    if u64::try_from(src_stat.st_size).ok() != u64::try_from(body.len()).ok() {
        return Err(());
    }
    if !contents_equal(&src_fd, body) {
        return Err(());
    }

    let target_root_fd = open(
        target_root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| ())?;
    let dst_fd = openat2(
        target_root_fd.as_fd(),
        rel_path,
        OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::from_raw_mode(0o666),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
    )
    .map_err(|_| ())?;

    let cloned = rustix::fs::ioctl_ficlone(&dst_fd, &src_fd).is_ok()
        && fstat(&dst_fd)
            .is_ok_and(|stat| u64::try_from(stat.st_size).ok() == u64::try_from(body.len()).ok())
        && contents_equal(&dst_fd, body);
    if !cloned {
        drop(dst_fd);
        let _ = std::fs::remove_file(target_root.join(rel_path));
        return Err(());
    }
    Ok(())
}

#[cfg(not(all(
    target_os = "linux",
    not(any(target_arch = "sparc", target_arch = "sparc64"))
)))]
fn try_clone_cow_inner(
    _source_root: &Path,
    _target_root: &Path,
    _rel: &[u8],
    _body: &[u8],
) -> Result<(), ()> {
    Err(())
}

#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "sparc", target_arch = "sparc64"))
))]
fn valid_relative(rel: &[u8]) -> bool {
    !rel.is_empty()
        && !rel.starts_with(b"/")
        && rel
            .split(|byte| *byte == b'/')
            .all(|part| !part.is_empty() && part != b"." && part != b"..")
}

#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "sparc", target_arch = "sparc64"))
))]
fn contents_equal<Fd: rustix::fd::AsFd>(fd: Fd, body: &[u8]) -> bool {
    let fd = fd.as_fd();
    let mut buf = [0u8; 65_536];
    let mut offset = 0usize;
    while offset < body.len() {
        let want = buf.len().min(body.len() - offset);
        let Ok(read_at) = u64::try_from(offset) else {
            return false;
        };
        match rustix::io::pread(fd, &mut buf[..want], read_at) {
            Ok(0) => return false,
            Ok(n) => {
                if buf[..n] != body[offset..offset + n] {
                    return false;
                }
                offset += n;
            }
            Err(_) => return false,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn scratch(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::SeqCst);
        let dir =
            std::env::temp_dir().join(format!("ruk-cow-unit-{tag}-{}-{id}", std::process::id()));
        if dir.exists() {
            std::fs::remove_dir_all(&dir).expect("clear scratch");
        }
        std::fs::create_dir_all(&dir).expect("scratch");
        dir
    }

    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "sparc", target_arch = "sparc64"))
    ))]
    fn probe_supported(dir: &Path) -> bool {
        use rustix::fs::{Mode, OFlags, ResolveFlags, openat2};
        std::fs::write(dir.join("probe-src"), b"probe").expect("probe src");
        let root = std::fs::File::open(dir).expect("probe root");
        let resolve = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS;
        let Ok(src_file) = openat2(
            &root,
            "probe-src",
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
            resolve,
        ) else {
            return false;
        };
        let Ok(dst_file) = openat2(
            &root,
            "probe-dst",
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::from_raw_mode(0o666),
            resolve,
        ) else {
            return false;
        };
        rustix::fs::ioctl_ficlone(&dst_file, &src_file).is_ok()
    }

    #[test]
    fn cow_clone_is_independent_both_directions_and_matches_body() {
        let base = scratch("iso");
        let source_root = base.join("primary");
        let target_root = base.join("worktree");
        std::fs::create_dir_all(source_root.join("sub/dir")).expect("src dirs");
        std::fs::create_dir_all(target_root.join("sub/dir")).expect("dst dirs");
        let body: Vec<u8> = (0..200_000u32)
            .map(|i| u8::try_from(i % 251).expect("mod 251 fits u8"))
            .collect();
        std::fs::write(source_root.join("sub/dir/file.bin"), &body).expect("write src");

        let outcome = try_clone_cow(&source_root, &target_root, b"sub/dir/file.bin", &body);
        let dst = target_root.join("sub/dir/file.bin");
        if outcome == CowOutcome::Fallback {
            #[cfg(all(
                target_os = "linux",
                not(any(target_arch = "sparc", target_arch = "sparc64"))
            ))]
            assert!(
                !probe_supported(&base),
                "filesystem supports FICLONE but clone fell back"
            );
            std::fs::write(&dst, &body).expect("caller fallback write");
        }
        assert_eq!(std::fs::read(&dst).expect("read dst"), body);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            assert_ne!(
                std::fs::metadata(&dst).expect("dst meta").ino(),
                std::fs::metadata(source_root.join("sub/dir/file.bin"))
                    .expect("src meta")
                    .ino(),
                "clone must be a new inode, not a hardlink"
            );
        }
        std::fs::write(source_root.join("sub/dir/file.bin"), b"primary-changed").expect("edit src");
        assert_eq!(std::fs::read(&dst).expect("read dst after src edit"), body);
        std::fs::write(&dst, b"dst-changed").expect("edit dst");
        assert_eq!(
            std::fs::read(source_root.join("sub/dir/file.bin")).expect("read src after dst edit"),
            b"primary-changed"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn dirty_or_missing_source_is_never_cloned() {
        let base = scratch("dirty");
        let source_root = base.join("primary");
        let target_root = base.join("worktree");
        std::fs::create_dir_all(&source_root).expect("src root");
        std::fs::create_dir_all(&target_root).expect("dst root");
        std::fs::write(source_root.join("a.txt"), b"dirty\n").expect("write src");

        assert_eq!(
            try_clone_cow(&source_root, &target_root, b"a.txt", b"committed\n"),
            CowOutcome::Fallback
        );
        assert!(
            !target_root.join("a.txt").exists(),
            "dirty bytes must not be cloned"
        );
        assert_eq!(
            try_clone_cow(&source_root, &target_root, b"missing.txt", b"committed\n"),
            CowOutcome::Fallback
        );
        assert!(!target_root.join("missing.txt").exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_source_is_never_followed() {
        let base = scratch("symlink");
        let source_root = base.join("primary");
        let target_root = base.join("worktree");
        std::fs::create_dir_all(&source_root).expect("src root");
        std::fs::create_dir_all(&target_root).expect("dst root");
        std::fs::write(source_root.join("real.txt"), b"committed\n").expect("write real");
        std::os::unix::fs::symlink("real.txt", source_root.join("link.txt")).expect("symlink");

        assert_eq!(
            try_clone_cow(&source_root, &target_root, b"link.txt", b"committed\n"),
            CowOutcome::Fallback
        );
        assert!(!target_root.join("link.txt").exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn zero_byte_body_falls_back_without_creating_dst() {
        let base = scratch("zero");
        let source_root = base.join("primary");
        let target_root = base.join("worktree");
        std::fs::create_dir_all(&source_root).expect("src root");
        std::fs::create_dir_all(&target_root).expect("dst root");
        std::fs::write(source_root.join("zero.txt"), b"").expect("write src");

        assert_eq!(
            try_clone_cow(&source_root, &target_root, b"zero.txt", b""),
            CowOutcome::Fallback
        );
        assert!(!target_root.join("zero.txt").exists());
        let _ = std::fs::remove_dir_all(&base);
    }
}
