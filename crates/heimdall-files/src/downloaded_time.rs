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

//! A downloaded file keeps the modification time the server listed for it, as the C#
//! `DownloadedFileTime` (e570a398), so a copy does not look newer than its source.

use std::fs::OpenOptions;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Sets the modification time of downloaded file `local` to `listed`, the time the server
/// listed. An unknown time (the epoch or before), one after `now`, or a failure to set it
/// leaves the file with the time of the download. Returns whether the time was applied;
/// never fails.
#[must_use]
pub fn keep_server_time(local: &Path, listed: SystemTime, now: SystemTime) -> bool {
    if !(listed > UNIX_EPOCH && listed <= now) {
        return false;
    }
    OpenOptions::new()
        .write(true)
        .open(local)
        .and_then(|file| file.set_modified(listed))
        .is_ok()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn written(dir: &Path) -> std::path::PathBuf {
        let path = dir.join("report.txt");
        std::fs::write(&path, b"data").expect("write");
        path
    }

    fn modified(path: &Path) -> SystemTime {
        std::fs::metadata(path)
            .and_then(|meta| meta.modified())
            .expect("modified")
    }

    #[test]
    fn a_listed_time_in_the_past_is_kept() {
        let dir = tempfile::tempdir().expect("dir");
        let path = written(dir.path());
        let listed = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        assert!(keep_server_time(&path, listed, SystemTime::now()));
        assert_eq!(modified(&path), listed);
    }

    #[test]
    fn an_unknown_or_future_time_leaves_the_time_of_the_download() {
        let dir = tempfile::tempdir().expect("dir");
        let path = written(dir.path());
        let before = modified(&path);
        let now = SystemTime::now();
        assert!(!keep_server_time(&path, UNIX_EPOCH, now));
        assert!(!keep_server_time(
            &path,
            UNIX_EPOCH - Duration::from_secs(60),
            now
        ));
        assert!(!keep_server_time(
            &path,
            now + Duration::from_secs(3600),
            now
        ));
        assert_eq!(modified(&path), before);
    }

    #[test]
    fn a_file_that_cannot_be_opened_is_no_failure() {
        let dir = tempfile::tempdir().expect("dir");
        let listed = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        assert!(!keep_server_time(
            &dir.path().join("missing"),
            listed,
            SystemTime::now()
        ));
    }
}
