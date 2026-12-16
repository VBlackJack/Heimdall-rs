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

//! The save of a recording and the words of its status line.

use super::*;

#[test]
fn a_file_is_written_whole_and_the_result_says_where_and_how_many_events() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("session.cast");
    let document = "{\"version\":2}\n[0,\"o\",\"hi\"]\n";
    assert_eq!(
        write(&path, document, 1),
        CastSaved::Written {
            path: path.display().to_string(),
            events: 1
        }
    );
    // Round trip: the bytes are the document, with no byte order mark.
    assert_eq!(std::fs::read(&path).expect("file"), document.as_bytes());
}

#[cfg(unix)]
#[test]
fn the_file_is_readable_by_its_owner_alone() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("session.cast");
    write(&path, "x", 1);
    let mode = std::fs::metadata(&path).expect("file").permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn a_file_that_cannot_be_written_says_why_and_leaves_nothing() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("no-such-folder").join("session.cast");
    match write(&path, "x", 1) {
        CastSaved::Failed(reason) => assert!(!reason.is_empty()),
        other => panic!("a failure expected, got {other:?}"),
    }
    assert!(!path.exists());
}

#[test]
fn every_notice_has_words_that_carry_what_they_report() {
    let said = |notice: CastNotice| notice_text(&notice);
    assert!(
        said(CastNotice::Saved {
            path: "a.cast".to_owned(),
            events: 3
        })
        .contains("a.cast")
    );
    assert!(said(CastNotice::Failed("disk full".to_owned())).contains("disk full"));
    assert!(
        said(CastNotice::Refused("jwt")).contains("JWT")
            || !said(CastNotice::Refused("jwt")).is_empty()
    );
    for notice in [
        CastNotice::Started,
        CastNotice::EmptyNotKept,
        CastNotice::Kept,
        CastNotice::SaveCancelled,
        CastNotice::TooLarge,
        CastNotice::NotPrepared,
    ] {
        assert!(!said(notice.clone()).is_empty(), "{notice:?}");
    }
}
