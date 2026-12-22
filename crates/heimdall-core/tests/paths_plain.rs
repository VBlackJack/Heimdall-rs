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

//! A path shown to the user without Windows' verbatim prefix.

use std::path::Path;

use heimdall_core::paths;

#[test]
fn a_verbatim_drive_path_loses_its_prefix_and_keeps_its_case() {
    assert_eq!(
        paths::plain(Path::new(r"\\?\C:\Users\Some One\Docs")),
        Path::new(r"C:\Users\Some One\Docs")
    );
}

#[test]
fn a_verbatim_unc_path_becomes_a_plain_unc_path() {
    assert_eq!(
        paths::plain(Path::new(r"\\?\UNC\srv\Share\x")),
        Path::new(r"\\srv\Share\x")
    );
}

#[test]
fn a_path_without_the_prefix_is_unchanged() {
    for path in [
        r"C:\a\b",
        r"\\srv\share",
        "/home/user/Docs",
        "relative/Path",
    ] {
        assert_eq!(paths::plain(Path::new(path)), Path::new(path));
    }
}

#[test]
fn the_compared_form_is_the_plain_one_without_case() {
    assert_eq!(
        paths::comparable(Path::new(r"\\?\UNC\Server\Share\X")),
        paths::comparable(Path::new(r"\\server\share\x"))
    );
}
