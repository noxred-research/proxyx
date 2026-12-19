//! The one read-only file policy of the offline audit commands (`audit --verify`,
//! `audit --summary` and `audit-review`, native and portable).
//!
//! An input must be a regular file. A final symbolic link, a directory and any special file (a
//! named pipe, a device, a socket) are refused, and the file is checked on the descriptor that
//! is then read, never by a path lookup that a later `open` could disagree with.
//!
//! * Unix: opened with `O_NOFOLLOW | O_NONBLOCK`. The first refuses a final link atomically with
//!   the open; the second keeps the open of a named pipe without a writer from blocking, so an
//!   unattended review cannot stall. The descriptor must then report a regular file.
//! * Windows: opened with `FILE_FLAG_OPEN_REPARSE_POINT`, then refused when the handle is a
//!   reparse point (a symbolic link or junction) or not a regular file.
//! * Elsewhere: the descriptor type check only; a final link is followed. This is a platform
//!   limit, not a decision.
//!
//! Links in a parent directory are not restricted: the operator controls the parent. A hard
//! link to a regular file is a regular file. The file is never created, modified or locked here.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

const NOT_REGULAR: &str = "the audit input is not a regular file";
const LINK: &str = "the audit input is a symbolic link; pass the file it points to";

/// Open `path` for reading as a regular file, with the metadata of the opened handle.
///
/// # Errors
/// [`io::ErrorKind::InvalidInput`] with a fixed message when the final component is a link or
/// the opened file is not a regular file; otherwise the error of the open. No message quotes the
/// path or the file.
pub(crate) fn open_regular(path: &Path) -> io::Result<(File, std::fs::Metadata)> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        options.custom_flags(windows::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path).map_err(link_error)?;
    let metadata = file.metadata()?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        if metadata.file_attributes() & windows::FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, LINK));
        }
    }
    if !metadata.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, NOT_REGULAR));
    }
    Ok((file, metadata))
}

/// `O_NOFOLLOW` reports a final link as `ELOOP` (`EMLINK` on FreeBSD); say so plainly.
#[cfg(unix)]
fn link_error(error: io::Error) -> io::Error {
    match error.raw_os_error() {
        Some(code) if code == libc::ELOOP || code == libc::EMLINK => {
            io::Error::new(io::ErrorKind::InvalidInput, LINK)
        }
        _ => error,
    }
}

#[cfg(not(unix))]
fn link_error(error: io::Error) -> io::Error {
    error
}

#[cfg(windows)]
mod windows {
    pub(super) const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    pub(super) const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::Read as _;
    use std::os::unix::fs::symlink;
    use std::process::Command;
    use std::sync::mpsc;
    use std::time::Duration;

    fn scratch() -> tempfile::TempDir {
        tempfile::tempdir().expect("temp dir")
    }

    #[test]
    fn opens_a_regular_file_and_a_hard_link_to_one() {
        let dir = scratch();
        let path = dir.path().join("log.jsonl");
        std::fs::write(&path, "abc").expect("write");
        let hard = dir.path().join("hard.jsonl");
        std::fs::hard_link(&path, &hard).expect("hard link");
        for candidate in [&path, &hard] {
            let (mut file, metadata) = open_regular(candidate).expect("open");
            assert_eq!(metadata.len(), 3);
            let mut text = String::new();
            file.read_to_string(&mut text).expect("read");
            assert_eq!(text, "abc");
        }
    }

    #[test]
    fn refuses_a_final_symlink_to_a_valid_file_and_names_it() {
        let dir = scratch();
        let path = dir.path().join("log.jsonl");
        std::fs::write(&path, "abc").expect("write");
        let link = dir.path().join("latest.jsonl");
        symlink(&path, &link).expect("symlink");
        let error = open_regular(&link).expect_err("symlink");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(error.to_string(), LINK);
        // a dangling link is refused the same way, not reported as a missing file
        let dangling = dir.path().join("dangling.jsonl");
        symlink(dir.path().join("absent"), &dangling).expect("symlink");
        assert_eq!(
            open_regular(&dangling).expect_err("dangling").to_string(),
            LINK
        );
    }

    #[test]
    fn accepts_a_link_in_a_parent_directory() {
        let dir = scratch();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).expect("dir");
        std::fs::write(real.join("log.jsonl"), "abc").expect("write");
        let parent = dir.path().join("alias");
        symlink(&real, &parent).expect("symlink");
        assert!(open_regular(&parent.join("log.jsonl")).is_ok());
    }

    #[test]
    fn refuses_a_directory_and_a_missing_file() {
        let dir = scratch();
        let error = open_regular(dir.path()).expect_err("directory");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(error.to_string(), NOT_REGULAR);
        let missing = dir.path().join("absent.jsonl");
        assert_eq!(
            open_regular(&missing).expect_err("missing").kind(),
            io::ErrorKind::NotFound
        );
        assert!(!missing.exists(), "opening never creates the file");
    }

    #[test]
    fn refuses_a_named_pipe_without_a_writer_without_blocking() {
        let dir = scratch();
        let fifo = dir.path().join("pipe");
        let made = Command::new("mkfifo").arg(&fifo).status().expect("mkfifo");
        assert!(made.success());
        let (sender, receiver) = mpsc::channel();
        // a regression would block in `open`; the thread is left behind and the test fails
        std::thread::spawn(move || {
            let _ = sender.send(open_regular(&fifo).map(|_| ()));
        });
        let result = receiver
            .recv_timeout(Duration::from_secs(10))
            .expect("opening a named pipe must not block");
        let error = result.expect_err("named pipe");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(error.to_string(), NOT_REGULAR);
    }
}
