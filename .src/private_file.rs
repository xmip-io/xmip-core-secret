//! A private file: one only the user this process runs as can read, kept so
//! that a crash at any step leaves either the file as it was or the file
//! whole, never half of one. Every key and identity the estate keeps on disk
//! is written here, once: the key-encryption keys of the `file` and `dpapi`
//! stores, a node's certificate and key, the cluster's authority, an ACME
//! account key and a person's operator key.
//!
//! **Owner-only before the first byte.** The bytes go to a file created for
//! them beside the one they become, and its access is set as it is created:
//! on Unix mode `0600`, a directory `0700`; on Windows an access list
//! granting the user this process runs as and `SYSTEM` full control and no
//! one else, protected from what the folder above passes down
//! ([`owner_only`]). A directory is created owner-only where it is absent;
//! one already there keeps what it has. Only the non-secret node start
//! number grants Windows administrators read access for readiness checks.
//!
//! **Synced, then switched.** The file is synced to the disk before it takes
//! its place — by a rename for [`replace`], for [`create`] by a link on Unix
//! and a move on Windows, each refusing a file already there — and the
//! directory is synced after, so the switch itself survives a crash. Every
//! file replaced whole is written so, by `file::whole`; its access and
//! never replacing another are what is added here.
//!
//! **A crash's leftover is swept.** A file written and never switched has a
//! name of one exact shape, `.<name>.<16 hex>.new`; whoever opens a folder
//! of private files removes those first ([`sweep`]), and nothing else.
//!
//! **What is not secret is kept the same way.** A chain or the anchors a
//! surface trusts are replaced whole and synced by [`replace_readable`],
//! readable as their directory lets; a chain written where a person named a
//! new file is created whole and synced by [`create_readable`], never over
//! one already there.

#[cfg(windows)]
mod windows;

use std::fs::{self, File};
use std::io::{ErrorKind, Result};
use std::path::Path;

use file::whole::{self, Written, held, is_leftover};
use xcore::spent::on_sync;

#[cfg(windows)]
pub use windows::{described, owner_only};

/// The directory at `path` and those above it, each created owner-only
/// where it is absent; one already there is left as it is.
///
/// # Errors
///
/// Where a directory cannot be created or its access set.
pub fn directory(path: &Path) -> Result<()> {
    if path.is_dir() {
        return Ok(());
    }
    cfg_select! {
        unix => {{
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(path)
        }}
        windows => {
            if let Some(parent) = path
                .parent()
                .filter(|parent| !parent.is_empty())
            {
                directory(parent)?;
            }
            match fs::create_dir(path) {
                Ok(()) => windows::protect_directory(path),
                Err(failure) if failure.kind() == ErrorKind::AlreadyExists => Ok(()),
                Err(failure) => Err(failure),
            }
        }
    }
}

/// `bytes` kept privately at `path`, in place of what was there.
///
/// # Errors
///
/// Where the directory, the file or the rename fails; what was at `path`
/// is then as it was.
pub fn replace(path: &Path, bytes: &[u8]) -> Result<()> {
    written(path, bytes, Access::Owner)?.over()
}

/// Keep a node's start number atomically. Windows administrators need to
/// read it to reject stale readiness reports across service restarts.
///
/// # Errors
///
/// Returns the same storage and permission errors as [`replace`].
pub fn replace_start(path: &Path, bytes: &[u8]) -> Result<()> {
    written(path, bytes, Access::Start)?.over()
}

/// `bytes` kept whole at `path`, in place of what was there, as [`replace`]
/// keeps them — written beside it, synced, renamed, the directory synced —
/// but readable as its directory lets: a certificate chain or the anchors a
/// surface trusts, which are not secret. A directory it creates is
/// created as any other.
///
/// # Errors
///
/// Where the directory, the file or the rename fails; what was at `path`
/// is then as it was.
pub fn replace_readable(path: &Path, bytes: &[u8]) -> Result<()> {
    written(path, bytes, Access::Inherited)?.over()
}

/// Every file a crash left in `folder` between writing and switching — a
/// name of exactly the shape a new file is given ([`is_leftover`])
/// — removed. Whoever opens a folder of private files calls it first; a
/// missing folder holds none.
///
/// # Errors
///
/// Where the folder cannot be listed or a leftover cannot be removed; one a
/// writer still holds open is left to it.
pub fn sweep(folder: &Path) -> Result<()> {
    let entries = match fs::read_dir(folder) {
        Ok(entries) => entries,
        Err(failure) if failure.kind() == ErrorKind::NotFound => return Ok(()),
        Err(failure) => return Err(failure),
    };
    for entry in entries {
        let entry = entry?;
        let leftover = entry.file_name().to_str().is_some_and(is_leftover);
        if leftover && entry.file_type()?.is_file() {
            match fs::remove_file(entry.path()) {
                // Another sweep took it first, or a writer still holds it
                // open: then it is being written, not what a crash left.
                Err(failure) if failure.kind() != ErrorKind::NotFound && !held(&failure) => {
                    return Err(failure);
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// The access a written file is created with.
#[derive(Clone, Copy)]
enum Access {
    /// The user this process runs as, alone.
    Owner,
    /// A node start number, readable by Windows administrators.
    Start,
    /// What the directory gives what is made in it.
    Inherited,
}

/// `bytes` kept privately at `path`, never over a file already there: a
/// key that replaced another is everything the other sealed, lost.
///
/// # Errors
///
/// [`ErrorKind::AlreadyExists`] where `path` is there; or the directory,
/// the file or the link fails, and nothing is at `path`.
pub fn create(path: &Path, bytes: &[u8]) -> Result<()> {
    linked(written(path, bytes, Access::Owner)?)
}

/// `bytes` kept whole at `path`, never over a file already there, as
/// [`create`] keeps them — written beside it, synced, linked, the directory
/// synced — but readable as its directory lets: a chain an authority signed,
/// written where a person named a file that must not be one already.
///
/// # Errors
///
/// [`ErrorKind::AlreadyExists`] where `path` is there; or the directory,
/// the file or the link fails, and nothing is at `path`.
pub fn create_readable(path: &Path, bytes: &[u8]) -> Result<()> {
    linked(written(path, bytes, Access::Inherited)?)
}

/// What was written put at its path, which a file already there refuses;
/// the directory synced. On Unix linked there. On Windows moved there
/// (`windows::moved_unless_there`), never linked: a file given a second
/// name and the first removed was refused the next rename over it for up to
/// a second, so a chain created and then renewed failed with `Access is
/// denied`. Either way nothing is left behind.
fn linked(written: Written) -> Result<()> {
    written.put(cfg_select! {
        windows => windows::moved_unless_there,
        _ => |fresh: &Path, path: &Path| fs::hard_link(fresh, path),
    })
}

/// `bytes` in a new file beside `path` with `access`, synced: the first
/// step of [`replace`] and [`create`], which a crash may leave, nothing
/// reads and [`sweep`] removes.
fn written(path: &Path, bytes: &[u8], access: Access) -> Result<Written> {
    if let Some(folder) = path.parent().filter(|folder| !folder.is_empty()) {
        match access {
            Access::Owner | Access::Start => directory(folder)?,
            Access::Inherited => fs::create_dir_all(folder)?,
        }
    }
    let open = |fresh: &Path| match access {
        Access::Owner | Access::Start => opened(fresh, access),
        Access::Inherited => whole::opened(fresh),
    };
    Written::beside(path, bytes, open, |sync| on_sync(sync))
}

/// A new file at `path`, owner-only as it is created.
fn opened(path: &Path, access: Access) -> Result<File> {
    cfg_select! {
        unix => {
            use std::os::unix::fs::OpenOptionsExt;
            let _ = access;
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
        }
        windows => windows::create(path, matches!(access, Access::Start)),
    }
}

/// The directory at `path` synced, so every name put inside it survives a
/// crash.
///
/// # Errors
///
/// Where the directory cannot be opened or synced.
pub fn synced(path: &Path) -> Result<()> {
    on_sync(|| file::synced::folder(path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use file::temporary::Folder;
    use std::path::PathBuf;

    /// A folder of the test's own, and a place in it not made yet.
    fn place(test: &str) -> (Folder, PathBuf) {
        let folder = Folder::new(&format!("secret-private-{test}"));
        let place = folder.join("place");
        (folder, place)
    }

    /// The access `path` has, as the platform says it.
    fn access(path: &Path) -> String {
        cfg_select! {
            unix => {
                use std::os::unix::fs::MetadataExt;
                let metadata = fs::metadata(path).expect("the file's metadata should be read");
                format!("{:o}", metadata.mode() & 0o777)
            }
            windows => described(path).expect("the file's access list should be described"),
        }
    }

    fn owner(directory: bool) -> String {
        cfg_select! {
            unix => (if directory { "700" } else { "600" }).to_string(),
            windows => owner_only(directory).expect("the owner-only list should be written"),
        }
    }

    #[test]
    fn only_the_start_number_is_readable_by_windows_administrators() {
        let (_folder, base) = place("start");
        let path = base.join("node.start.toml");
        let expected = cfg_select! {
            windows => format!("{}(A;;FR;;;BA)", owner(false)),
            unix => owner(false),
        };
        for number in [b"1", b"2"] {
            replace_start(&path, number).expect("start number");
            assert_eq!(access(&path), expected);
            assert_eq!(access(&base), owner(true));
        }
        replace(&path, b"private").expect("ordinary replacement");
        assert_eq!(access(&path), owner(false));
    }

    #[test]
    fn a_private_file_and_its_directory_are_the_owners_alone() {
        let (_folder, base) = place("access");
        let path = base.join("inner").join("key.pem");
        replace(&path, b"secret").expect("the file should be kept");
        assert_eq!(fs::read(&path).expect("the file should be read"), b"secret");
        assert_eq!(access(&path), owner(false));
        assert_eq!(
            access(path.parent().expect("the path should have a parent")),
            owner(true)
        );
        assert_eq!(access(&base), owner(true));
        create(&base.join("account.key"), b"made").expect("the file should be created");
        assert_eq!(access(&base.join("account.key")), owner(false));
    }

    #[test]
    fn a_file_is_replaced_whole_and_created_never_over_one() {
        let (_folder, base) = place("replace");
        let path = base.join("key.pem");
        replace(&path, b"first").expect("the file should be kept");
        replace(&path, b"second").expect("the file should be replaced");
        assert_eq!(fs::read(&path).expect("the file should be read"), b"second");
        let refused =
            create(&path, b"third").expect_err("a file already there should refuse the create");
        assert_eq!(refused.kind(), ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&path).expect("the file should be read"), b"second");
        let left: Vec<_> = fs::read_dir(&base)
            .expect("the folder should be listed")
            .collect();
        assert_eq!(left.len(), 1, "no written file is left beside it");
    }

    #[test]
    fn a_crash_after_the_bytes_are_written_leaves_the_file_as_it_was() {
        let (_folder, base) = place("crash");
        let path = base.join("key.pem");
        replace(&path, b"old").expect("the file should be kept");
        let new = written(&path, b"new", Access::Owner).expect("the file should be written");
        assert_eq!(fs::read(&path).expect("the file should be read"), b"old");
        assert_eq!(
            access(new.fresh()),
            owner(false),
            "owner-only before a byte"
        );
        let fresh = new.fresh().to_path_buf();
        drop(new);
        // A crash runs no drop, so what it leaves is still there.
        fs::write(&fresh, b"new").expect("the leftover should be written");
        replace(&path, b"newer").expect("the file should be replaced after the crash");
        assert_eq!(fs::read(&path).expect("the file should be read"), b"newer");

        // The next to open the folder sweeps what the crash left, and only that.
        let lookalikes = [
            ".key.pem.0123456789ABCDEF.new",
            ".key.pem.0123456789abcde.new",
            "..0123456789abcdef.new",
            "key.pem.0123456789abcdef.new",
            ".key.pem.0123456789abcdef.old",
        ];
        for name in lookalikes {
            fs::write(base.join(name), b"kept").expect("the file should be written");
        }
        assert!(fresh.exists());
        sweep(&base).expect("the folder should be swept");
        assert!(!fresh.exists(), "the leftover is removed");
        for name in lookalikes {
            assert!(base.join(name).exists(), "{name} is not a leftover");
        }
        assert_eq!(fs::read(&path).expect("the file should be read"), b"newer");
        sweep(&base.join("absent")).expect("a missing folder should hold no leftover");
    }

    #[test]
    fn a_readable_file_is_replaced_whole_and_synced() {
        let (_folder, base) = place("readable");
        let path = base.join("chain.pem");
        replace_readable(&path, b"first").expect("the file should be kept");
        replace_readable(&path, b"second").expect("the file should be replaced");
        assert_eq!(fs::read(&path).expect("the file should be read"), b"second");
        let left: Vec<_> = fs::read_dir(&base)
            .expect("the folder should be listed")
            .collect();
        assert_eq!(left.len(), 1, "no written file is left beside it");
        assert_ne!(access(&path), owner(false), "readable as the folder lets");
    }

    #[test]
    fn a_readable_file_is_created_whole_and_never_over_one() {
        let (_folder, base) = place("created-readable");
        let path = base.join("inner").join("operator.pem");
        create_readable(&path, b"first").expect("the file should be created");
        assert_eq!(fs::read(&path).expect("the file should be read"), b"first");
        let refused = create_readable(&path, b"second")
            .expect_err("a file already there should refuse the create");
        assert_eq!(refused.kind(), ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&path).expect("the file should be read"), b"first");
        let folder = path.parent().expect("the path should have a parent");
        let left: Vec<_> = fs::read_dir(folder)
            .expect("the folder should be listed")
            .collect();
        assert_eq!(left.len(), 1, "no written file is left beside it");
        assert_ne!(access(&path), owner(false), "readable as the folder lets");
        // A chain created, then renewed at once: on Windows a created file
        // that had been given a second name was refused this rename.
        replace_readable(&path, b"renewed").expect("the file should be renewed");
        assert_eq!(
            fs::read(&path).expect("the file should be read"),
            b"renewed"
        );
    }

    /// The share mode a scanner reads with: read, write and delete.
    #[cfg(windows)]
    const SHARE_ALL: u32 = 0x1 | 0x2 | 0x4;

    #[cfg(windows)]
    #[test]
    fn a_file_another_process_holds_as_a_scanner_does_is_replaced_whole() {
        use std::os::windows::fs::OpenOptionsExt;
        let (_folder, base) = place("held");
        let path = base.join("operator.pem");
        create_readable(&path, b"first").expect("the file should be created");
        let scanner = fs::OpenOptions::new()
            .read(true)
            .share_mode(SHARE_ALL)
            .open(&path)
            .expect("the file should open as a scanner holds it");
        replace_readable(&path, b"second").expect("the file should be replaced while it is held");
        drop(scanner);
        assert_eq!(fs::read(&path).expect("the file should be read"), b"second");
        assert_eq!(
            fs::read_dir(&base)
                .expect("the folder should be listed")
                .count(),
            1,
            "nothing beside it"
        );
    }

    #[test]
    fn a_switch_that_fails_leaves_nothing_beside_its_target() {
        let (_folder, base) = place("refused-switch");
        let path = base.join("operator.pem");
        fs::create_dir_all(path.join("in-the-way"))
            .expect("a folder should be made where the file goes");
        replace_readable(&path, b"new").expect_err("a folder in the way should refuse the switch");
        let left = fs::read_dir(&base).expect("the folder should be listed");
        assert_eq!(left.count(), 1, "the written file is removed");
    }
}
