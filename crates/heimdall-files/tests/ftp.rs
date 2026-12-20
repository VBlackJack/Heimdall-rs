/*
 * Copyright 2026 Julien Bombled
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

//! The Files session over FTP, against an FTP server run in the test on a temporary folder:
//! what the Files tab relies on, the FTP way.

use std::path::{Path, PathBuf};
use std::time::Duration;

use heimdall_files::conflict::{Choice, Kind};
use heimdall_files::{
    FtpClient, FtpSecurity, FtpTarget, ItemKind, Refusal, RemoteError, RemotePath, RemoteSession,
    Root,
};
use tokio_util::sync::CancellationToken;

/// Longest wait for the test server, or for one operation.
const STEP: Duration = Duration::from_secs(20);

/// Serves `root` over FTP, over explicit FTPS with the certificate and key files `ftps`
/// names when given, on a free local port; returns the port.
///
/// The server's listener is bound before this returns: a connection made once it does is
/// queued until the server accepts it, and no other test's server can take the port.
async fn listen(root: &Path, ftps: Option<(PathBuf, PathBuf)>) -> u16 {
    heimdall_test_ftp::serve(root, ftps).await
}

/// Serves `root` over FTP on a free local port; returns the port.
async fn serve(root: &Path) -> u16 {
    listen(root, None).await
}

async fn session(root: &Path) -> RemoteSession {
    let port = serve(root).await;
    let client = FtpClient::connect(&FtpTarget {
        host: "127.0.0.1".to_owned(),
        port,
        username: None,
        password: String::new(),
        passive: true,
        security: FtpSecurity::Plain,
        timeout: STEP,
    })
    .await
    .expect("connected");
    RemoteSession::Ftp(client)
}

/// The lines the tests log: each test looks for those naming what it is about, so tests
/// running side by side do not mix them up.
/// With the name of the thread that logged it: a test runs on a thread of its own, named
/// after it.
static LOGGED: std::sync::Mutex<Vec<(Option<String>, String)>> = std::sync::Mutex::new(Vec::new());

/// Keeps each warning and error in [`LOGGED`], as `LEVEL message`. Not the rest: the test
/// server's own lines come through whatever the maximum level says.
struct Capture;

impl log::Log for Capture {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= log::Level::Warn
    }

    fn log(&self, record: &log::Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        if let Ok(mut lines) = LOGGED.lock() {
            lines.push((
                std::thread::current().name().map(str::to_owned),
                format!("{} {}", record.level(), record.args()),
            ));
        }
    }

    fn flush(&self) {}
}

static CAPTURE: Capture = Capture;

/// Starts keeping the lines logged, once for the test binary.
fn capture_log() {
    static INSTALLED: std::sync::Once = std::sync::Once::new();
    INSTALLED.call_once(|| {
        let _ = log::set_logger(&CAPTURE);
        log::set_max_level(log::LevelFilter::Warn);
    });
}

/// What the log says when an upload file could not be removed.
const LEFT_BEHIND_LINE: &str = "FTP temporary upload file could not be removed";

/// The warnings and errors logged so far that name `needle`.
fn logged_with(needle: &str) -> Vec<String> {
    logged_matching(needle, false)
}

/// [`logged_with`], by the calling test only: a line logged by a test running side by side
/// is not counted.
fn logged_here(needle: &str) -> Vec<String> {
    logged_matching(needle, true)
}

fn logged_matching(needle: &str, this_test_only: bool) -> Vec<String> {
    let here = std::thread::current().name().map(str::to_owned);
    LOGGED
        .lock()
        .map(|lines| {
            lines
                .iter()
                .filter(|(thread, line)| {
                    line.contains(needle) && (!this_test_only || *thread == here)
                })
                .map(|(_, line)| line.clone())
                .collect()
        })
        .unwrap_or_default()
}

fn names(items: &[heimdall_files::RemoteItem]) -> Vec<String> {
    let mut names: Vec<String> = items
        .iter()
        .map(|item| String::from_utf8_lossy(&item.name).into_owned())
        .collect();
    names.sort();
    names
}

#[tokio::test]
async fn a_folder_is_listed_created_and_renamed_without_replacing() {
    let root = tempfile::tempdir().expect("root");
    std::fs::write(root.path().join("notes.txt"), b"hello").expect("file");
    std::fs::create_dir(root.path().join("logs")).expect("folder");
    let session = session(root.path()).await;
    let top = session
        .canonical(&RemotePath::from("."))
        .await
        .expect("current folder");
    let listed = session.list(&top).await.expect("listed");
    assert_eq!(names(&listed), ["logs", "notes.txt"]);
    let notes = listed
        .iter()
        .find(|item| item.name == b"notes.txt")
        .expect("notes");
    assert_eq!((notes.kind, notes.size), (ItemKind::File, Some(5)));
    let logs = listed
        .iter()
        .find(|item| item.name == b"logs")
        .expect("logs");
    assert_eq!(logs.kind, ItemKind::Directory);

    session.make_folder(&top.join(b"made")).await.expect("made");
    assert!(root.path().join("made").is_dir());

    // An existing target is refused, never replaced.
    let refused = session
        .rename(&top.join(b"notes.txt"), &top.join(b"made"))
        .await;
    assert!(
        matches!(refused, Err(RemoteError::Refused { .. })),
        "{refused:?}"
    );
    assert!(root.path().join("notes.txt").is_file());
    // Onto an existing file too, which a server may replace itself.
    std::fs::write(root.path().join("taken.txt"), b"taken").expect("file");
    let refused = session
        .rename(&top.join(b"notes.txt"), &top.join(b"taken.txt"))
        .await;
    assert!(
        matches!(refused, Err(RemoteError::Refused { .. })),
        "{refused:?}"
    );
    assert_eq!(
        std::fs::read(root.path().join("taken.txt")).expect("read"),
        b"taken"
    );
    session
        .rename(&top.join(b"notes.txt"), &top.join(b"renamed.txt"))
        .await
        .expect("renamed");
    assert_eq!(
        std::fs::read(root.path().join("renamed.txt")).expect("read"),
        b"hello"
    );
}

#[tokio::test]
async fn a_folder_is_removed_with_everything_in_it() {
    let root = tempfile::tempdir().expect("root");
    let tree = root.path().join("tree");
    std::fs::create_dir_all(tree.join("a/b")).expect("folders");
    std::fs::write(tree.join("a/b/deep.txt"), b"x").expect("file");
    std::fs::write(tree.join("top.txt"), b"y").expect("file");
    let session = session(root.path()).await;
    let top = session
        .canonical(&RemotePath::from("."))
        .await
        .expect("top");
    session.remove(&top.join(b"tree")).await.expect("removed");
    assert!(!tree.exists());
}

#[tokio::test]
async fn a_file_goes_up_and_down_whole_and_an_upload_never_replaces_unasked() {
    let root = tempfile::tempdir().expect("root");
    let local = tempfile::tempdir().expect("local");
    let payload: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let source = local.path().join("payload.bin");
    std::fs::write(&source, &payload).expect("source");
    let session = session(root.path()).await;
    let top = session
        .canonical(&RemotePath::from("."))
        .await
        .expect("top");
    let remote = top.join(b"payload.bin");
    let cancel = CancellationToken::new();

    let mut reported = 0;
    let sent = session
        .upload(&source, &remote, false, &cancel, |done| reported = done)
        .await
        .expect("uploaded");
    assert_eq!(
        (sent, reported),
        (payload.len() as u64, payload.len() as u64)
    );
    assert_eq!(
        std::fs::read(root.path().join("payload.bin")).expect("read"),
        payload
    );
    let hidden: Vec<_> = std::fs::read_dir(root.path())
        .expect("listed")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    assert_eq!(hidden.len(), 1, "no temporary file left: {hidden:?}");

    // Not asked to replace: refused, the file untouched.
    std::fs::write(&source, b"other").expect("changed");
    let refused = session
        .upload(&source, &remote, false, &cancel, |_| {})
        .await;
    assert!(
        matches!(refused, Err(RemoteError::Refused { .. })),
        "{refused:?}"
    );
    assert_eq!(
        std::fs::read(root.path().join("payload.bin")).expect("read"),
        payload
    );
    session
        .upload(&source, &remote, true, &cancel, |_| {})
        .await
        .expect("replaced");
    assert_eq!(
        std::fs::read(root.path().join("payload.bin")).expect("read"),
        b"other"
    );

    let target = local.path().join("back.bin");
    let got = session
        .download(&remote, &target, &cancel, |_| {})
        .await
        .expect("downloaded");
    assert_eq!(got, 5);
    assert_eq!(std::fs::read(&target).expect("read"), b"other");
    assert!(!local.path().join("back.bin.heimdall-part").exists());
}

/// C# e570a398: a downloaded file takes the time the server lists; an unknown or future time
/// leaves the time of the download.
#[tokio::test]
async fn a_download_keeps_the_listed_time_unless_it_is_unknown_or_in_the_future() {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    let root = tempfile::tempdir().expect("root");
    let local = tempfile::tempdir().expect("local");
    let session = session(root.path()).await;
    let top = session
        .canonical(&RemotePath::from("."))
        .await
        .expect("top");
    let now = SystemTime::now();
    let past = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    for (name, listed, kept) in [
        ("past", past, true),
        ("future", now + Duration::from_hours(720), false),
        ("epoch", UNIX_EPOCH, false),
    ] {
        let served = root.path().join(name);
        std::fs::write(&served, b"data").expect("served");
        std::fs::File::options()
            .write(true)
            .open(&served)
            .and_then(|file| file.set_modified(listed))
            .expect("dated");
        let target = local.path().join(name);
        session
            .download(
                &top.join(name.as_bytes()),
                &target,
                &CancellationToken::new(),
                |_| {},
            )
            .await
            .expect("downloaded");
        let got = std::fs::metadata(&target)
            .and_then(|meta| meta.modified())
            .expect("time");
        if kept {
            assert_eq!(got, listed, "{name}");
        } else {
            assert!(
                got > now - Duration::from_hours(1) && got <= SystemTime::now(),
                "{name}: {got:?}"
            );
        }
    }
}

#[tokio::test]
async fn a_file_put_there_by_someone_else_during_an_upload_is_never_replaced() {
    let root = tempfile::tempdir().expect("root");
    let local = tempfile::tempdir().expect("local");
    let source = local.path().join("report.pdf");
    std::fs::write(&source, vec![7u8; 300_000]).expect("source");
    let session = session(root.path()).await;
    let top = session
        .canonical(&RemotePath::from("."))
        .await
        .expect("top");
    let theirs = root.path().join("report.pdf");
    // Another client writes the same name while the data is being sent.
    let mut arrived = false;
    let refused = session
        .upload(
            &source,
            &top.join(b"report.pdf"),
            false,
            &CancellationToken::new(),
            |_| {
                if !arrived {
                    std::fs::write(&theirs, b"someone else's").expect("theirs");
                    arrived = true;
                }
            },
        )
        .await;
    assert!(arrived, "the other client wrote during the upload");
    // Refused for the name taken, not for any reply the server gave: a session the server
    // closed on a timeout (421) is a refusal too, and leaves the temporary file behind.
    assert_eq!(
        refused,
        Err(RemoteError::Refused {
            refusal: Refusal::Failure,
            message: b"already exists".to_vec(),
        })
    );
    assert_eq!(
        std::fs::read(&theirs).expect("theirs"),
        b"someone else's",
        "their file is untouched"
    );
    let left: Vec<_> = std::fs::read_dir(root.path())
        .expect("listed")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    assert_eq!(left.len(), 1, "no temporary file left: {left:?}");
}

#[tokio::test]
async fn a_file_read_whole_is_replaced_only_while_unchanged_and_nothing_is_left_beside_it() {
    let root = tempfile::tempdir().expect("root");
    let file = root.path().join("nginx.conf");
    std::fs::write(&file, b"listen 80;\n").expect("file");
    std::fs::create_dir(root.path().join("conf.d")).expect("folder");
    let session = session(root.path()).await;
    let top = session
        .canonical(&RemotePath::from("."))
        .await
        .expect("top");
    let remote = top.join(b"nginx.conf");
    let cancel = CancellationToken::new();

    let (data, opened) = session
        .read_whole(&remote, 1024, &cancel)
        .await
        .expect("read");
    assert_eq!(data, b"listen 80;\n");
    assert_eq!(opened.size, Some(11));
    assert_eq!(
        session.fingerprint(&remote).await.expect("described"),
        opened,
        "described the same way twice"
    );
    assert_eq!(
        session.read_whole(&remote, 4, &cancel).await,
        Err(RemoteError::FileTooLarge)
    );
    assert_eq!(
        session
            .read_whole(&top.join(b"conf.d"), 1024, &cancel)
            .await,
        Err(RemoteError::NotAFile)
    );

    let saved = session
        .replace_if(&remote, b"listen 443;\n", &opened, &cancel)
        .await
        .expect("replaced");
    assert_eq!(std::fs::read(&file).expect("read"), b"listen 443;\n");
    assert_eq!(saved.size, Some(12));
    let left: Vec<_> = std::fs::read_dir(root.path())
        .expect("listed")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    assert_eq!(left.len(), 2, "no temporary file nor backup left: {left:?}");

    // Over what was first read: the file changed since, left as it is.
    assert_eq!(
        session
            .replace_if(&remote, b"stale\n", &opened, &cancel)
            .await,
        Err(RemoteError::Changed)
    );
    assert_eq!(std::fs::read(&file).expect("read"), b"listen 443;\n");
    // Changed by someone else: refused too.
    std::fs::write(&file, b"listen 8080; # by someone else\n").expect("changed");
    assert_eq!(
        session
            .replace_if(&remote, b"mine\n", &saved, &cancel)
            .await,
        Err(RemoteError::Changed)
    );
    assert_eq!(
        std::fs::read(&file).expect("read"),
        b"listen 8080; # by someone else\n"
    );
    // A folder is never replaced.
    let folder = session
        .fingerprint(&top.join(b"conf.d"))
        .await
        .expect("described");
    assert_eq!(
        session
            .replace_if(&top.join(b"conf.d"), b"x", &folder, &cancel)
            .await,
        Err(RemoteError::DestinationNotAFile)
    );
    assert!(root.path().join("conf.d").is_dir());
    let left: Vec<_> = std::fs::read_dir(root.path())
        .expect("listed")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    assert_eq!(left.len(), 2, "nothing left by a refusal: {left:?}");
}

#[tokio::test]
async fn an_upload_file_left_behind_by_a_refused_upload_is_said_in_the_log() {
    capture_log();
    let root = tempfile::tempdir().expect("root");
    let local = tempfile::tempdir().expect("local");
    let source = local.path().join("stuck.bin");
    // Large enough for the data to still be on its way once the server has the file.
    std::fs::write(&source, vec![7u8; 4_000_000]).expect("source");
    let session = session(root.path()).await;
    let top = session
        .canonical(&RemotePath::from("."))
        .await
        .expect("top");
    let theirs = root.path().join("stuck.bin");
    let temporary = root.path().join(".heimdall-upload-stuck.bin");
    let mut swapped = false;
    // While the data is sent, another client takes the name, and the upload file becomes
    // a folder, which the server cannot delete as a file.
    let refused = session
        .upload(
            &source,
            &top.join(b"stuck.bin"),
            false,
            &CancellationToken::new(),
            |_| {
                if !swapped && std::fs::rename(&temporary, root.path().join("aside.bin")).is_ok() {
                    std::fs::create_dir(&temporary).expect("folder");
                    std::fs::write(temporary.join("inside"), b"x").expect("inside");
                    std::fs::write(&theirs, b"someone else's").expect("theirs");
                    swapped = true;
                }
            },
        )
        .await;
    assert!(swapped, "the upload file was there during the upload");
    assert!(
        matches!(refused, Err(RemoteError::Refused { .. })),
        "{refused:?}"
    );
    assert!(temporary.is_dir(), "still there");
    // The line says that a file was left, never which: a path stays out of the log.
    let warned = logged_here(LEFT_BEHIND_LINE);
    assert!(
        warned.iter().any(|line| line.starts_with("WARN")),
        "{warned:?}"
    );
    assert!(
        logged_with(".heimdall-upload-").is_empty(),
        "no path in the log"
    );

    // One whose upload file went away says nothing: there is nothing left to remove, as
    // the C# looks before it deletes.
    let theirs = root.path().join("gone.bin");
    let temporary = root.path().join(".heimdall-upload-gone.bin");
    let mut moved = false;
    let refused = session
        .upload(
            &source,
            &top.join(b"gone.bin"),
            false,
            &CancellationToken::new(),
            |_| {
                if !moved && std::fs::rename(&temporary, root.path().join("gone-aside.bin")).is_ok()
                {
                    std::fs::write(&theirs, b"someone else's").expect("theirs");
                    moved = true;
                }
            },
        )
        .await;
    assert!(moved, "the upload file was there during the upload");
    assert!(
        matches!(refused, Err(RemoteError::Refused { .. })),
        "{refused:?}"
    );
    assert!(!temporary.exists());
    assert_eq!(logged_here(LEFT_BEHIND_LINE), warned);
}

#[tokio::test]
async fn an_upload_never_replaces_a_folder() {
    let root = tempfile::tempdir().expect("root");
    std::fs::create_dir(root.path().join("logs")).expect("folder");
    let local = tempfile::tempdir().expect("local");
    let source = local.path().join("logs");
    std::fs::write(&source, b"a file").expect("source");
    let session = session(root.path()).await;
    let top = session
        .canonical(&RemotePath::from("."))
        .await
        .expect("top");
    let refused = session
        .upload(
            &source,
            &top.join(b"logs"),
            true,
            &CancellationToken::new(),
            |_| {},
        )
        .await;
    assert_eq!(refused, Err(RemoteError::DestinationNotAFile));
    assert!(root.path().join("logs").is_dir());
}

#[tokio::test]
async fn only_a_regular_file_is_downloaded() {
    let root = tempfile::tempdir().expect("root");
    std::fs::create_dir(root.path().join("folder")).expect("folder");
    let local = tempfile::tempdir().expect("local");
    let session = session(root.path()).await;
    let top = session
        .canonical(&RemotePath::from("."))
        .await
        .expect("top");
    let refused = session
        .download(
            &top.join(b"folder"),
            &local.path().join("folder"),
            &CancellationToken::new(),
            |_| {},
        )
        .await;
    assert_eq!(refused, Err(RemoteError::NotAFile));
}

#[tokio::test]
async fn a_folder_goes_up_and_comes_back_whole_and_a_second_upload_asks_first() {
    let root = tempfile::tempdir().expect("root");
    let local = tempfile::tempdir().expect("local");
    let source = local.path().join("site");
    std::fs::create_dir_all(source.join("css")).expect("folders");
    std::fs::write(source.join("index.html"), b"<html>").expect("file");
    std::fs::write(source.join("css/site.css"), b"body{}").expect("file");
    let session = session(root.path()).await;
    let top = session
        .canonical(&RemotePath::from("."))
        .await
        .expect("top");
    let cancel = CancellationToken::new();
    let up = [Root {
        remote: top.join(b"site"),
        local: source.clone(),
        kind: Kind::Folder,
        stamp: heimdall_files::Stamp::default(),
    }];
    let plan = session.plan_upload(&up, &cancel).await.expect("planned");
    assert!(!plan.has_conflicts());
    let ready = plan.resolve(&[]).expect("resolved");
    let sent = session
        .run(false, &ready[0], &cancel, |_| {})
        .await
        .expect("uploaded");
    assert_eq!(sent.skipped, 0);
    assert_eq!(
        std::fs::read(root.path().join("site/css/site.css")).expect("read"),
        b"body{}"
    );

    // Again: the folders are added to, every file is asked about.
    let again = session.plan_upload(&up, &cancel).await.expect("planned");
    let answers: Vec<_> = again
        .conflicts()
        .map(|(index, _, _)| (index, Choice::AutoRename))
        .collect();
    assert_eq!(answers.len(), 2, "the two files, not the folders");
    let ready = again.resolve(&answers).expect("resolved");
    session
        .run(false, &ready[0], &cancel, |_| {})
        .await
        .expect("uploaded");
    assert_eq!(
        std::fs::read(root.path().join("site/css/site (copy).css")).expect("copy"),
        b"body{}"
    );
    assert!(root.path().join("site/index (copy).html").is_file());

    let back = local.path().join("back");
    let down = [Root {
        remote: top.join(b"site"),
        local: back.clone(),
        kind: Kind::Folder,
        stamp: heimdall_files::Stamp::default(),
    }];
    let plan = session
        .plan_download(&down, &cancel)
        .await
        .expect("planned");
    let ready = plan.resolve(&[]).expect("resolved");
    let got = session
        .run(true, &ready[0], &cancel, |_| {})
        .await
        .expect("downloaded");
    assert_eq!(got.skipped, 0);
    assert_eq!(
        std::fs::read(back.join("index.html")).expect("read"),
        b"<html>"
    );
    assert_eq!(
        std::fs::read(back.join("css/site.css")).expect("read"),
        b"body{}"
    );
}

/// Serves `root` over FTP, keeping every command the client sends.
async fn session_logged(root: &Path) -> (RemoteSession, heimdall_test_ftp::CommandLog) {
    let log = heimdall_test_ftp::CommandLog::default();
    let port = heimdall_test_ftp::serve_logged(root, None, Some(log.clone())).await;
    let client = FtpClient::connect(&FtpTarget {
        host: "127.0.0.1".to_owned(),
        port,
        username: None,
        password: String::new(),
        passive: true,
        security: FtpSecurity::Plain,
        timeout: STEP,
    })
    .await
    .expect("connected");
    (RemoteSession::Ftp(client), log)
}

/// How many folders the server was asked to list.
fn listings(log: &heimdall_test_ftp::CommandLog) -> usize {
    log.lock()
        .expect("log")
        .iter()
        .filter(|line| line.starts_with("MLSD"))
        .count()
}

#[tokio::test]
async fn an_upload_plan_lists_only_the_destination_and_the_folders_known_to_exist() {
    let root = tempfile::tempdir().expect("root");
    let local = tempfile::tempdir().expect("local");
    let source = local.path().join("site");
    std::fs::create_dir_all(source.join("css/deep")).expect("folders");
    std::fs::write(source.join("index.html"), b"<html>").expect("file");
    std::fs::write(source.join("css/deep/a.css"), b"a").expect("file");
    let (session, log) = session_logged(root.path()).await;
    let top = session
        .canonical(&RemotePath::from("."))
        .await
        .expect("top");
    let up = [Root {
        remote: top.join(b"site"),
        local: source,
        kind: Kind::Folder,
        stamp: heimdall_files::Stamp::default(),
    }];
    let plan = session
        .plan_upload(&up, &CancellationToken::new())
        .await
        .expect("planned");
    assert!(!plan.has_conflicts());
    assert_eq!(
        listings(&log),
        1,
        "only the destination: the folders the upload creates are not asked for"
    );

    // Once the folders exist, each is listed: they are known from the listing above it.
    std::fs::create_dir_all(root.path().join("site/css/deep")).expect("remote folders");
    std::fs::write(root.path().join("site/index.html"), b"old").expect("remote file");
    let before = listings(&log);
    let again = session
        .plan_upload(&up, &CancellationToken::new())
        .await
        .expect("planned");
    assert!(
        again.has_conflicts(),
        "the file that is there is asked about"
    );
    assert_eq!(
        listings(&log) - before,
        4,
        "the destination, site, site/css and site/css/deep"
    );
}

#[tokio::test]
async fn a_folder_planned_where_a_remote_file_has_its_name_is_a_conflict_not_a_failure() {
    let root = tempfile::tempdir().expect("root");
    let local = tempfile::tempdir().expect("local");
    let source = local.path().join("site");
    std::fs::create_dir_all(&source).expect("folder");
    std::fs::write(source.join("index.html"), b"<html>").expect("file");
    std::fs::write(root.path().join("site"), b"not a folder").expect("remote file");
    let (session, log) = session_logged(root.path()).await;
    let top = session
        .canonical(&RemotePath::from("."))
        .await
        .expect("top");
    let up = [Root {
        remote: top.join(b"site"),
        local: source,
        kind: Kind::Folder,
        stamp: heimdall_files::Stamp::default(),
    }];
    let plan = session
        .plan_upload(&up, &CancellationToken::new())
        .await
        .expect("planned, not failed");
    let conflicts: Vec<_> = plan.conflicts().collect();
    assert!(!conflicts.is_empty(), "the file in the way is asked about");
    assert_eq!(conflicts[0].0, 0, "the folder itself");
    assert_eq!(conflicts[0].2.in_the_way, Some(Kind::File));
    assert_eq!(listings(&log), 1, "the file is never listed as a folder");
}

#[tokio::test]
async fn a_stopped_download_resumes_where_it_stopped_while_the_file_is_unchanged() {
    let root = tempfile::tempdir().expect("root");
    let local = tempfile::tempdir().expect("local");
    let payload: Vec<u8> = (0..2_000_000u32).map(|i| (i % 253) as u8).collect();
    std::fs::write(root.path().join("big.bin"), &payload).expect("remote file");
    let session = session(root.path()).await;
    let top = session
        .canonical(&RemotePath::from("."))
        .await
        .expect("top");
    let remote = top.join(b"big.bin");
    let target = local.path().join("big.bin");

    // Stopped after its first bytes: the part file stays.
    let cancel = CancellationToken::new();
    let stopped = session
        .download(&remote, &target, &cancel, |_| cancel.cancel())
        .await;
    assert_eq!(stopped, Err(RemoteError::Cancelled));
    let part = local.path().join("big.bin.heimdall-part");
    let kept = std::fs::metadata(&part).expect("part kept").len();
    assert!(kept > 0 && kept < payload.len() as u64, "{kept}");
    assert!(
        !target.exists(),
        "never under the real name before it is whole"
    );

    // Resumed: the first report is already past what was kept.
    let mut first = None;
    let got = session
        .download(&remote, &target, &CancellationToken::new(), |done| {
            first.get_or_insert(done);
        })
        .await
        .expect("resumed");
    assert_eq!(got, payload.len() as u64);
    assert!(
        first.expect("reported") > kept,
        "resumed after {kept} bytes"
    );
    assert_eq!(std::fs::read(&target).expect("read"), payload);
    assert!(!part.exists());
}

#[tokio::test]
async fn a_file_changed_since_the_stop_is_downloaded_again_from_the_start() {
    let root = tempfile::tempdir().expect("root");
    let local = tempfile::tempdir().expect("local");
    let first: Vec<u8> = (0..2_000_000u32).map(|i| (i % 253) as u8).collect();
    std::fs::write(root.path().join("big.bin"), &first).expect("remote file");
    let session = session(root.path()).await;
    let top = session
        .canonical(&RemotePath::from("."))
        .await
        .expect("top");
    let remote = top.join(b"big.bin");
    let target = local.path().join("big.bin");
    let cancel = CancellationToken::new();
    let _ = session
        .download(&remote, &target, &cancel, |_| cancel.cancel())
        .await;
    assert!(local.path().join("big.bin.heimdall-part").exists());

    // Another file under the same name: a resume would splice two files together.
    let second: Vec<u8> = (0..1_500_000u32).map(|i| (i % 241) as u8).collect();
    std::fs::write(root.path().join("big.bin"), &second).expect("changed");
    let got = session
        .download(&remote, &target, &CancellationToken::new(), |_| {})
        .await
        .expect("downloaded");
    assert_eq!(got, second.len() as u64);
    assert_eq!(std::fs::read(&target).expect("read"), second);
}

#[cfg(unix)]
#[tokio::test]
async fn removing_a_link_removes_the_link_and_never_what_it_points_to() {
    let root = tempfile::tempdir().expect("root");
    let kept = root.path().join("kept");
    std::fs::create_dir(&kept).expect("folder");
    std::fs::write(kept.join("precious.txt"), b"keep").expect("file");
    std::os::unix::fs::symlink(&kept, root.path().join("link")).expect("link");
    let session = session(root.path()).await;
    let top = session
        .canonical(&RemotePath::from("."))
        .await
        .expect("top");
    let result = session.remove(&top.join(b"link")).await;
    assert!(
        kept.join("precious.txt").is_file(),
        "what the link points to is untouched: {result:?}"
    );
}

#[tokio::test]
async fn a_download_never_replaces_a_local_file_unasked() {
    let root = tempfile::tempdir().expect("root");
    std::fs::write(root.path().join("report.txt"), b"theirs").expect("remote");
    let local = tempfile::tempdir().expect("local");
    let target = local.path().join("report.txt");
    std::fs::write(&target, b"mine").expect("local file");
    let session = session(root.path()).await;
    let top = session
        .canonical(&RemotePath::from("."))
        .await
        .expect("top");
    let cancel = CancellationToken::new();

    let refused = session
        .download_with(&top.join(b"report.txt"), &target, false, &cancel, |_| {})
        .await;
    assert_eq!(refused, Err(RemoteError::LocalExists));
    assert_eq!(std::fs::read(&target).expect("kept"), b"mine");
    session
        .download_with(&top.join(b"report.txt"), &target, true, &cancel, |_| {})
        .await
        .expect("replaced when agreed");
    assert_eq!(std::fs::read(&target).expect("replaced"), b"theirs");
}

/// An FTPS server on `root` with a fresh certificate for `localhost`; its port and the
/// certificate, to trust or not.
async fn serve_ftps(root: &Path, keys: &Path) -> (u16, Vec<u8>) {
    let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("cert");
    let cert = keys.join("cert.pem");
    let key = keys.join("key.pem");
    std::fs::write(&cert, issued.cert.pem()).expect("cert file");
    std::fs::write(&key, issued.signing_key.serialize_pem()).expect("key file");
    let port = listen(root, Some((cert, key))).await;
    (port, issued.cert.der().to_vec())
}

/// A TLS client trusting `trusted` alone.
fn trusting(trusted: &[u8]) -> tokio_rustls::TlsConnector {
    use std::sync::Arc;
    use tokio_rustls::rustls::crypto::ring::default_provider;
    use tokio_rustls::rustls::pki_types::CertificateDer;
    use tokio_rustls::rustls::{ClientConfig, RootCertStore};

    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(trusted.to_vec()))
        .expect("root");
    let config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(config))
}

fn ftps_target(port: u16, connector: tokio_rustls::TlsConnector) -> FtpTarget {
    FtpTarget {
        host: "127.0.0.1".to_owned(),
        port,
        username: None,
        password: String::new(),
        passive: true,
        security: FtpSecurity::Explicit {
            connector,
            domain: "localhost".to_owned(),
        },
        timeout: STEP,
    }
}

#[tokio::test]
async fn explicit_ftps_lists_and_transfers_over_tls_with_a_trusted_certificate() {
    let root = tempfile::tempdir().expect("root");
    let keys = tempfile::tempdir().expect("keys");
    std::fs::write(root.path().join("secret.txt"), b"over tls").expect("file");
    let (port, cert) = serve_ftps(root.path(), keys.path()).await;
    let client = FtpClient::connect(&ftps_target(port, trusting(&cert)))
        .await
        .expect("connected over TLS");
    let session = RemoteSession::Ftp(client);
    let top = session
        .canonical(&RemotePath::from("."))
        .await
        .expect("top");
    assert_eq!(
        names(&session.list(&top).await.expect("listed")),
        ["secret.txt"]
    );
    let local = tempfile::tempdir().expect("local");
    let target = local.path().join("secret.txt");
    session
        .download(
            &top.join(b"secret.txt"),
            &target,
            &CancellationToken::new(),
            |_| {},
        )
        .await
        .expect("downloaded");
    assert_eq!(std::fs::read(&target).expect("read"), b"over tls");
}

#[tokio::test]
async fn explicit_ftps_refuses_a_certificate_it_does_not_trust() {
    let root = tempfile::tempdir().expect("root");
    let keys = tempfile::tempdir().expect("keys");
    let (port, _) = serve_ftps(root.path(), keys.path()).await;
    // Another certificate trusted: not the server's.
    let other = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("cert");
    let refused = FtpClient::connect(&ftps_target(port, trusting(other.cert.der()))).await;
    assert!(
        matches!(refused, Err(heimdall_files::FtpConnectError::Tls(_))),
        "{refused:?}"
    );
}

#[tokio::test]
async fn an_unknown_certificate_stops_the_handshake_and_is_kept_then_once_trusted_goes_through() {
    use heimdall_tls::{Period, PresentedSlot, UserTrust, UserVerdict, connector, fingerprint};

    // Pinned and current: the certificate the test server makes is.
    let trusting = |fingerprints: Vec<[u8; 32]>| -> UserTrust {
        std::sync::Arc::new(move |der, _| {
            if fingerprints.contains(&fingerprint(der)) {
                UserVerdict::Pinned {
                    period: Period::Current,
                    for_servers: true,
                }
            } else {
                UserVerdict::Untrusted
            }
        })
    };

    let root = tempfile::tempdir().expect("root");
    let keys = tempfile::tempdir().expect("keys");
    let (port, cert) = serve_ftps(root.path(), keys.path()).await;

    // Self-signed: the system does not trust it, nor has the user.
    let presented = PresentedSlot::default();
    let stopped = FtpClient::connect(&ftps_target(
        port,
        connector(trusting(Vec::new()), presented.clone()),
    ))
    .await;
    assert!(
        matches!(stopped, Err(heimdall_files::FtpConnectError::Tls(_))),
        "{stopped:?}"
    );
    let shown = presented
        .lock()
        .expect("slot")
        .clone()
        .expect("kept for the question")
        .der;
    assert_eq!(shown, cert, "the certificate the server presented");

    // Trusted by its fingerprint: through.
    let trusted = vec![fingerprint(&shown)];
    let client = FtpClient::connect(&ftps_target(
        port,
        connector(trusting(trusted), PresentedSlot::default()),
    ))
    .await
    .expect("trusted");
    let session = RemoteSession::Ftp(client);
    session
        .canonical(&RemotePath::from("."))
        .await
        .expect("a working session");

    // Another fingerprint trusted is not this one.
    let other = vec![fingerprint(b"another certificate")];
    let refused = FtpClient::connect(&ftps_target(
        port,
        connector(trusting(other), PresentedSlot::default()),
    ))
    .await;
    assert!(refused.is_err());
}
