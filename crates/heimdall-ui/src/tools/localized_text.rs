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

//! A text a tool keeps in its state and writes when it is shown, so that it follows the
//! language shown rather than the one of the moment it was made.

use std::fmt;
use std::io;
use std::sync::Arc;

/// A text written each time it is read. Its closure holds data (counts, names, errors),
/// never a text already translated.
#[derive(Clone)]
pub struct LocalizedText {
    say: Arc<dyn Fn() -> String + Send + Sync>,
    /// Whether the text is written at each read, for the tests to tell a tool's own text
    /// from one kept as it came.
    #[cfg(test)]
    deferred: bool,
}

impl LocalizedText {
    /// The text `say` writes, in the language shown when it is read.
    pub fn new(say: impl Fn() -> String + Send + Sync + 'static) -> Self {
        Self {
            say: Arc::new(say),
            #[cfg(test)]
            deferred: true,
        }
    }

    /// A text that is not ours to translate, as what a server or the system says.
    pub fn fixed(said: impl Into<String>) -> Self {
        let said = said.into();
        Self {
            say: Arc::new(move || said.clone()),
            #[cfg(test)]
            deferred: false,
        }
    }

    /// The sentence `sentence` writes for the file failure `error`, of which only its kind
    /// and system code are kept.
    pub(super) fn file_failure(error: &io::Error, sentence: fn(&io::Error) -> String) -> Self {
        let (kind, code) = (error.kind(), error.raw_os_error());
        Self::new(move || {
            sentence(&code.map_or_else(|| io::Error::from(kind), io::Error::from_raw_os_error))
        })
    }

    /// The text in the language shown.
    #[must_use]
    pub fn text(&self) -> String {
        (self.say)()
    }

    /// Whether the text was made by [`Self::new`].
    #[cfg(test)]
    pub(super) fn is_deferred(&self) -> bool {
        self.deferred
    }

    /// Whether the text in the language shown is empty.
    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.text().is_empty()
    }

    /// Whether the text in the language shown holds `needle`.
    #[cfg(test)]
    pub(super) fn contains(&self, needle: &str) -> bool {
        self.text().contains(needle)
    }
}

/// Compares the text shown in the current language, not the cause it was written from: it
/// exists for the tests, through the types that hold a text and derive equality.
impl PartialEq for LocalizedText {
    fn eq(&self, other: &Self) -> bool {
        self.text() == other.text()
    }
}

impl Eq for LocalizedText {}

impl fmt::Debug for LocalizedText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.text(), f)
    }
}

impl fmt::Display for LocalizedText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text())
    }
}

/// What the tools' tests share to check the texts they keep.
#[cfg(test)]
pub(super) mod support {
    use heimdall_app::tools::ToolId;
    use heimdall_app::{App, AppConfig, Message as AppMessage, TabId, ToolsMessage};
    use heimdall_ssh::AgentSource;
    use heimdall_term::GridSize;

    use super::LocalizedText;

    /// Whether `kept` holds a text written when it is shown.
    pub(in super::super) fn deferred(kept: Option<&LocalizedText>) -> bool {
        kept.is_some_and(LocalizedText::is_deferred)
    }

    /// A tool tab's identifier, from an application of its own.
    pub(in super::super) fn tool_tab() -> TabId {
        let dir = tempfile::tempdir().expect("dir");
        let dir = dir.path();
        let mut app = App::new(AppConfig {
            profiles_file: dir.join("profiles.toml"),
            known_hosts: dir.join("known_hosts"),
            legacy_dir: None,
            agent: AgentSource::Disabled,
            initial_grid: GridSize { cols: 80, rows: 24 },
            files_start: dir.to_owned(),
            system_credentials: heimdall_app::SystemCredentials::memory(),
        });
        let _ = app.update(AppMessage::Tools(ToolsMessage::Open {
            tool: ToolId::Routes,
            title: String::new(),
            context: heimdall_app::tools::ToolContext::default(),
        }));
        app.tabs[0].id
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn the_closure_is_evaluated_at_each_read() {
        let reads = Arc::new(AtomicUsize::new(0));
        let counted = reads.clone();
        let said =
            LocalizedText::new(move || (counted.fetch_add(1, Ordering::SeqCst) + 1).to_string());
        assert_eq!(reads.load(Ordering::SeqCst), 0, "nothing written when made");
        assert_eq!(said.text(), "1");
        assert_eq!(said.clone().text(), "2");
        assert!(said.is_deferred());
    }

    #[test]
    fn a_fixed_text_is_kept_as_it_came() {
        let said = LocalizedText::fixed("os error 5");
        assert_eq!(said.text(), "os error 5");
        assert_eq!(format!("{said:?}"), "\"os error 5\"");
        assert!(!said.is_deferred());
    }
}
