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

//! What a server may put on the clipboard (OSC 52), and the policy changed on an open
//! terminal.

use heimdall_term::{ClipboardPolicy, GridSize, Terminal, TerminalConfig};

/// The largest text accepted, in bytes.
const LIMIT: usize = 128 * 1024;

fn allowed() -> Terminal {
    Terminal::new(
        GridSize { cols: 20, rows: 5 },
        TerminalConfig {
            clipboard: ClipboardPolicy::AllowWrite,
            ..TerminalConfig::default()
        },
    )
}

/// The store of `length` times the letter a, in base64.
fn store(length: usize) -> Vec<u8> {
    let mut text = "YWFh".repeat(length / 3);
    text.push_str(["", "YQ==", "YWE="][length % 3]);
    format!("\x1b]52;c;{text}\x07").into_bytes()
}

#[test]
fn the_text_is_never_printed() {
    let output = allowed().feed(&store(3));
    assert_eq!(output.clipboard.as_deref(), Some("aaa"));
    assert!(!format!("{output:?}").contains("aaa"));
}

#[test]
fn an_empty_or_oversized_text_is_refused_and_leaves_an_earlier_one() {
    let mut term = allowed();
    assert_eq!(term.feed(&store(0)).clipboard, None);
    assert_eq!(
        term.feed(&store(LIMIT)).clipboard.map(|text| text.len()),
        Some(LIMIT)
    );
    assert_eq!(term.feed(&store(LIMIT + 1)).clipboard, None);
    for refused in [0, LIMIT + 1] {
        let mut both = store(5);
        both.extend(store(refused));
        assert_eq!(term.feed(&both).clipboard, Some("aaaaa".to_owned()));
    }
}

#[test]
fn switched_off_on_an_open_terminal_the_history_stays_and_no_title_is_said() {
    // More history than the default keeps: passing it by mistake would cut it.
    let mut term = Terminal::new(
        GridSize { cols: 20, rows: 5 },
        TerminalConfig {
            scrollback_lines: 20_000,
            clipboard: ClipboardPolicy::AllowWrite,
            ..TerminalConfig::default()
        },
    );
    term.feed(b"\x1b]2;title\x07");
    term.feed("line\r\n".repeat(15_000).as_bytes());
    term.scroll(30_000);
    let history = term.display_offset();
    assert!(history > 10_000);
    term.scroll_to_bottom();
    term.set_clipboard_policy(ClipboardPolicy::Disabled);
    let output = term.feed(&store(3));
    assert_eq!((output.clipboard, output.title), (None, None));
    term.scroll(30_000);
    assert_eq!(term.display_offset(), history);
    term.set_clipboard_policy(ClipboardPolicy::AllowWrite);
    let output = term.feed(&store(3));
    assert_eq!(output.clipboard, Some("aaa".to_owned()));
    assert_eq!(output.title, None);
    assert!(
        term.feed(b"\x1b]52;c;?\x07").replies.is_empty(),
        "the clipboard is never read back to the server"
    );
}
