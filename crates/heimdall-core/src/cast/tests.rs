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

//! The format of a recording, its limits, and its masked export, as the C#
//! `AsciinemaCastRecorderTests`.

use super::*;

/// A GitHub token of the shape the redaction rules know.
const TOKEN: &str = "ghp_0123456789abcdefghijklmnopqrstuvwxyz";

fn ms(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

fn recorder() -> CastRecorder {
    CastRecorder::new(80, 24, "")
}

/// The lines of a serialized recording, parsed.
fn lines(file: &str) -> Vec<serde_json::Value> {
    file.lines()
        .map(|line| serde_json::from_str(line).expect("every line is JSON"))
        .collect()
}

/// The output of a file, put together.
fn output_of(file: &str) -> String {
    lines(file)
        .iter()
        .skip(1)
        .filter(|event| event[1] == "o")
        .map(|event| event[2].as_str().expect("text").to_owned())
        .collect()
}

#[test]
fn the_header_says_the_version_the_size_the_start_and_term_only() {
    let mut cast = CastRecorder::new(100, 30, "  web 1  ");
    cast.write_output_at(ms(5), b"hi");
    let file = cast.serialize(false).expect("serializes");
    let header = &lines(&file)[0];
    assert_eq!(header["version"], 2);
    assert_eq!(header["width"], 100);
    assert_eq!(header["height"], 30);
    assert!(header["timestamp"].as_u64().expect("a Unix time") > 1_700_000_000);
    assert_eq!(
        header["env"],
        serde_json::json!({ "TERM": "xterm-256color" })
    );
    assert_eq!(header["title"], "web 1");
    // Nothing else: no user, no machine.
    let keys: Vec<&String> = header.as_object().expect("object").keys().collect();
    assert_eq!(keys.len(), 6, "{keys:?}");
}

#[test]
fn a_session_without_a_title_has_no_title_in_its_header() {
    let mut cast = recorder();
    cast.write_output_at(ms(1), b"x");
    let file = cast.serialize(false).expect("serializes");
    assert!(lines(&file)[0].get("title").is_none());
}

#[test]
fn a_size_below_one_is_one() {
    let cast = CastRecorder::new(0, 0, "");
    let file = cast.serialize(false).expect("serializes");
    assert_eq!(lines(&file)[0]["width"], 1);
    assert_eq!(lines(&file)[0]["height"], 1);
}

#[test]
fn events_are_lines_of_time_type_and_data() {
    let mut cast = recorder();
    cast.write_output_at(ms(0), b"a");
    cast.write_output_at(Duration::from_micros(1_500_250), b"b");
    cast.write_output_at(Duration::from_secs(3), b"c");
    let file = cast.serialize(false).expect("serializes");
    let body: Vec<&str> = file.lines().skip(1).collect();
    assert_eq!(
        body,
        [r#"[0,"o","a"]"#, r#"[1.50025,"o","b"]"#, r#"[3,"o","c"]"#]
    );
    assert!(file.ends_with('\n'));
}

#[test]
fn control_characters_quotes_and_backslashes_stay_on_their_line() {
    let mut cast = recorder();
    cast.write_output_at(ms(1), b"\x1b[31mred\x1b[0m \"q\" \\ \r\n\t\x07\x00 end");
    let file = cast.serialize(false).expect("serializes");
    assert_eq!(file.lines().count(), 2, "one header, one event");
    assert_eq!(
        output_of(&file),
        "\u{1b}[31mred\u{1b}[0m \"q\" \\ \r\n\t\u{7}\u{0} end"
    );
    assert!(!file.contains('\u{1b}'), "escaped, not raw");
}

#[test]
fn a_character_split_between_two_reads_is_whole() {
    let text = "h\u{e9}llo \u{20ac} \u{1f512}";
    let bytes = text.as_bytes();
    for cut in 1..bytes.len() {
        let mut cast = recorder();
        cast.write_output_at(ms(1), &bytes[..cut]);
        cast.write_output_at(ms(2), &bytes[cut..]);
        let file = cast.serialize(false).expect("serializes");
        assert_eq!(output_of(&file), text, "cut at {cut}");
    }
}

#[test]
fn a_byte_one_at_a_time_gives_the_same_text() {
    let text = "\u{1f512}\u{e9}x";
    let mut cast = recorder();
    for byte in text.as_bytes() {
        cast.write_output_at(ms(1), &[*byte]);
    }
    let file = cast.serialize(false).expect("serializes");
    assert_eq!(output_of(&file), text);
    // The incomplete bytes made no event of their own.
    assert_eq!(cast.event_count(), 3);
}

#[test]
fn an_invalid_byte_becomes_the_replacement_character() {
    let mut cast = recorder();
    cast.write_output_at(ms(1), b"a\xffb\xc3");
    cast.write_output_at(ms(2), b"\x28c");
    let file = cast.serialize(false).expect("serializes");
    assert_eq!(output_of(&file), "a\u{fffd}b\u{fffd}(c");
}

#[test]
fn a_sequence_never_finished_gives_nothing() {
    let mut cast = recorder();
    cast.write_output_at(ms(1), b"\xe2\x82");
    assert!(!cast.has_events());
}

#[test]
fn times_never_go_back() {
    let mut cast = recorder();
    cast.write_output_at(ms(500), b"a");
    cast.write_resize_at(ms(100), 90, 30);
    cast.write_output_at(ms(200), b"b");
    cast.write_output_at(ms(900), b"c");
    let times: Vec<f64> = lines(&cast.serialize(false).expect("serializes"))
        .iter()
        .skip(1)
        .map(|event| event[0].as_f64().expect("a time"))
        .collect();
    assert_eq!(times, [0.5, 0.5, 0.5, 0.9]);
    assert!(times.windows(2).all(|pair| pair[0] <= pair[1]));
}

#[test]
fn the_clock_of_a_live_recording_does_not_go_back() {
    let mut cast = recorder();
    for _ in 0..50 {
        cast.write_output(b"x");
        cast.write_resize(80, 24);
    }
    let times: Vec<f64> = lines(&cast.serialize(false).expect("serializes"))
        .iter()
        .skip(1)
        .map(|event| event[0].as_f64().expect("a time"))
        .collect();
    assert_eq!(times.len(), 100);
    assert!(times.windows(2).all(|pair| pair[0] <= pair[1]));
}

#[test]
fn a_resize_is_an_r_event_with_the_new_size() {
    let mut cast = recorder();
    cast.write_output_at(ms(1), b"a");
    cast.write_resize_at(ms(2), 132, 43);
    cast.write_resize_at(ms(3), 0, 10);
    cast.write_resize_at(ms(3), 10, 0);
    let file = cast.serialize(false).expect("serializes");
    assert_eq!(file.lines().nth(2), Some(r#"[0.002,"r","132x43"]"#));
    assert_eq!(cast.event_count(), 2, "a size of zero is no event");
}

#[test]
fn nothing_is_taken_after_the_stop() {
    let mut cast = recorder();
    cast.write_output_at(ms(1), b"a");
    cast.stop();
    cast.write_output_at(ms(2), b"b");
    cast.write_resize_at(ms(2), 10, 10);
    assert!(!cast.is_recording());
    assert_eq!(cast.event_count(), 1);
}

#[test]
fn the_text_is_bounded() {
    let mut cast = CastRecorder::with_limits(80, 24, "", 10, 100);
    cast.write_output_at(ms(1), b"12345678");
    cast.write_output_at(ms(2), "ab\u{20ac}".as_bytes());
    cast.write_output_at(ms(3), b"more");
    cast.write_resize_at(ms(4), 5, 5);
    assert!(cast.was_truncated());
    let file = cast.serialize(false).expect("serializes");
    // The cut is on a character: two bytes of room, the three-byte character does not fit.
    assert_eq!(output_of(&file), "12345678ab");
    assert_eq!(cast.event_count(), 2);
}

#[test]
fn the_events_are_bounded() {
    let mut cast = CastRecorder::with_limits(80, 24, "", 1000, 3);
    for _ in 0..10 {
        cast.write_output_at(ms(1), b"x");
    }
    assert!(cast.was_truncated());
    assert_eq!(cast.event_count(), 3);
}

#[test]
fn a_recording_does_not_print_its_text() {
    let mut cast = recorder();
    cast.write_output_at(ms(1), TOKEN.as_bytes());
    assert!(!format!("{cast:?}").contains(TOKEN));
}

#[test]
fn the_file_is_named_after_the_session_and_the_time() {
    let at = UNIX_EPOCH + Duration::from_secs(1_790_000_000);
    let time = UtcTime::of(at);
    assert_eq!(
        export_file_name("web/1 *prod*", at),
        format!(
            "web_1__prod_-{:04}{:02}{:02}-{:02}{:02}{:02}.cast",
            time.year, time.month, time.day, time.hour, time.minute, time.second
        )
    );
    assert!(export_file_name("  ", at).starts_with("session-"));
    let name = export_file_name("", at);
    assert_eq!(
        std::path::Path::new(&name)
            .extension()
            .and_then(|e| e.to_str()),
        Some(CAST_EXTENSION)
    );
}

// The masked export.

/// The engine's masking of the whole text.
fn redacted(whole: &str) -> String {
    crate::redaction::redact(whole, crate::redaction::RedactionOptions::default())
        .expect("masks")
        .text
}

fn masked(cast: &CastRecorder) -> String {
    cast.serialize(true).expect("masks")
}

#[test]
fn a_masked_export_hides_what_the_rules_know_and_keeps_the_rest() {
    let mut cast = recorder();
    cast.write_output_at(ms(10), b"$ echo hello\r\nhello\r\n");
    cast.write_output_at(ms(20), format!("token {TOKEN}\r\n").as_bytes());
    cast.write_output_at(ms(30), b"done\r\n");
    let file = masked(&cast);
    assert!(!file.contains(TOKEN));
    assert!(file.contains("[masked:github-token]"));
    let events = lines(&file);
    assert_eq!(events.len(), 4, "the events keep their own lines");
    assert_eq!(events[1][0].as_f64(), Some(0.01));
    assert_eq!(events[2][0].as_f64(), Some(0.02));
    assert_eq!(events[3][0].as_f64(), Some(0.03));
    assert_eq!(events[3][2], "done\r\n");
}

#[test]
fn a_masked_export_hides_a_password_prompt_answer_the_server_echoed() {
    let mut cast = recorder();
    cast.write_output_at(ms(10), b"bob@host's password: ");
    cast.write_output_at(ms(20), b"hunter2\r\n");
    cast.write_output_at(ms(30), b"Last login: Mon\r\n");
    let file = masked(&cast);
    assert!(!file.contains("hunter2"), "{file}");
}

#[test]
fn a_masked_export_hides_a_private_key_and_a_header() {
    let mut cast = recorder();
    cast.write_output_at(
        ms(1),
        b"-----BEGIN OPENSSH PRIVATE KEY-----\r\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU\r\nAAAAB3NzaC1yc2EAAAADAQABAAABAQ\r\n-----END OPENSSH PRIVATE KEY-----\r\n",
    );
    cast.write_output_at(ms(2), b"Authorization: Bearer abcdef0123456789abcdef\r\n");
    let file = masked(&cast);
    assert!(!file.contains("b3BlbnNzaC1rZXktdjEAAAAABG5vbmU"), "{file}");
    assert!(!file.contains("AAAAB3NzaC1yc2EAAAADAQABAAABAQ"), "{file}");
    assert!(!file.contains("abcdef0123456789abcdef"), "{file}");
}

#[test]
fn a_secret_cut_between_two_reads_is_not_left_in_either() {
    for cut in 1..TOKEN.len() {
        let (a, b) = TOKEN.split_at(cut);
        let mut cast = recorder();
        cast.write_output_at(ms(10), format!("before {a}").as_bytes());
        cast.write_output_at(ms(20), format!("{b} after\r\n").as_bytes());
        cast.write_output_at(ms(30), b"tail\r\n");
        let file = masked(&cast);
        assert!(!file.contains(a) || a.len() < 4, "cut {cut}: {file}");
        assert!(!file.contains(b) || b.len() < 4, "cut {cut}: {file}");
        let text = output_of(&file);
        let whole = format!("before {TOKEN} after\r\ntail\r\n");
        assert_eq!(text, redacted(&whole), "cut {cut}");
        assert!(text.contains("[masked:github-token]"), "cut {cut}: {text}");
        assert!(text.starts_with("before "), "cut {cut}");
        assert!(text.ends_with(" after\r\ntail\r\n"), "cut {cut}");
    }
}

#[test]
fn a_secret_cut_between_reads_keeps_the_times_outside_it() {
    let (a, b) = TOKEN.split_at(10);
    let mut cast = recorder();
    cast.write_output_at(ms(10), b"first\r\n");
    cast.write_output_at(ms(20), format!("tok {a}").as_bytes());
    cast.write_output_at(ms(30), format!("{b}\r\n").as_bytes());
    cast.write_output_at(ms(40), b"last\r\n");
    let events = lines(&masked(&cast));
    let times: Vec<f64> = events
        .iter()
        .skip(1)
        .map(|e| e[0].as_f64().expect("a time"))
        .collect();
    assert_eq!(times.first(), Some(&0.01));
    assert_eq!(times.last(), Some(&0.04));
    assert!(times.windows(2).all(|pair| pair[0] <= pair[1]));
    assert_eq!(events[1][2], "first\r\n");
    assert_eq!(events.last().expect("an event")[2], "last\r\n");
}

#[test]
fn the_output_of_a_masked_export_is_the_masking_of_the_whole_text() {
    let mut cast = recorder();
    let mut all = String::new();
    for (index, chunk) in [
        "login: bob\r\n",
        "Password: hunter2\r\n",
        "export API_TOKEN=abcdef0123456789\r\n",
        "curl -H 'Authorization: Bearer abcdef0123456789abcdef' x\r\n",
        "ok\r\n",
    ]
    .iter()
    .enumerate()
    {
        cast.write_output_at(
            ms(u64::try_from(index).expect("small") * 10),
            chunk.as_bytes(),
        );
        all.push_str(chunk);
    }
    let expected = crate::redaction::redact(&all, crate::redaction::RedactionOptions::default())
        .expect("masks")
        .text;
    assert_eq!(output_of(&masked(&cast)), expected);
}

#[test]
fn a_masked_export_leaves_resizes_in_place_and_in_order() {
    let mut cast = recorder();
    cast.write_output_at(ms(10), b"a\r\n");
    cast.write_resize_at(ms(15), 100, 40);
    cast.write_output_at(ms(20), format!("{TOKEN}\r\n").as_bytes());
    let events = lines(&masked(&cast));
    assert_eq!(events[2][1], "r");
    assert_eq!(events[2][2], "100x40");
    assert_eq!(events[3][2], "[masked:github-token]\r\n");
}

#[test]
fn a_masked_export_masks_the_title() {
    let mut cast = CastRecorder::new(80, 24, &format!("deploy {TOKEN}"));
    cast.write_output_at(ms(1), b"x");
    assert!(!masked(&cast).contains(TOKEN));
}

#[test]
fn an_event_that_is_not_output_alone_is_exported_whole() {
    let mut cast = recorder();
    cast.write_resize_at(ms(1), 100, 40);
    let file = masked(&cast);
    assert_eq!(file.lines().count(), 2);
}

#[test]
fn a_masked_export_of_nothing_is_a_header() {
    let file = masked(&recorder());
    assert_eq!(file.lines().count(), 1);
}

#[test]
fn a_text_the_rules_cannot_read_whole_is_refused_masked_and_exported_unmasked() {
    let mut cast = CastRecorder::new(80, 24, "");
    let chunk = vec![b'x'; 1024 * 1024];
    for _ in 0..5 {
        cast.write_output_at(ms(1), &chunk);
    }
    assert_eq!(
        cast.serialize(true).expect_err("refused"),
        CastError::TooLarge
    );
    assert!(cast.serialize(false).is_ok());
}

#[test]
fn a_private_use_character_in_the_output_does_not_break_the_split() {
    let mut cast = recorder();
    cast.write_output_at(ms(1), "a\u{e000}b\r\n".as_bytes());
    cast.write_output_at(ms(2), format!("{TOKEN}\r\n").as_bytes());
    let events = lines(&masked(&cast));
    assert_eq!(events.len(), 3);
    assert_eq!(events[1][2], "a\u{e000}b\r\n");
}

#[test]
fn a_masked_export_is_idempotent() {
    let mut cast = recorder();
    cast.write_output_at(ms(1), format!("token {TOKEN}\r\n").as_bytes());
    let once = output_of(&masked(&cast));
    let mut again = recorder();
    again.write_output_at(ms(1), once.as_bytes());
    assert_eq!(output_of(&masked(&again)), once);
}

#[test]
fn a_secret_split_over_four_reads_is_masked_whole() {
    let len = TOKEN.len();
    let whole = format!("before {TOKEN} after\r\n");
    let expected = redacted(&whole);
    for first in (1..len).step_by(5) {
        for second in ((first + 1)..len).step_by(7) {
            for third in ((second + 1)..len).step_by(6) {
                let mut cast = recorder();
                cast.write_output_at(ms(1), format!("before {}", &TOKEN[..first]).as_bytes());
                cast.write_output_at(ms(2), &TOKEN.as_bytes()[first..second]);
                cast.write_output_at(ms(3), &TOKEN.as_bytes()[second..third]);
                cast.write_output_at(ms(4), format!("{} after\r\n", &TOKEN[third..]).as_bytes());
                let file = masked(&cast);
                assert_eq!(output_of(&file), expected, "cuts {first} {second} {third}");
                assert!(!file.contains(&TOKEN[8..]), "cuts {first} {second} {third}");
            }
        }
    }
}

#[test]
fn known_limitation_a_secret_with_a_display_code_inside_it_is_not_masked() {
    // The masking reads the raw output: a token a program colours in the middle is two
    // pieces to the rules. The lab note of this limitation is in the export dialog; stripping
    // the control codes before masking is a later follow-up.
    let (a, b) = TOKEN.split_at(12);
    let mut cast = recorder();
    cast.write_output_at(ms(1), format!("token {a}\x1b[1m{b}\r\n").as_bytes());
    let file = masked(&cast);
    assert!(output_of(&file).contains(a), "documented: not masked");
}

#[test]
fn a_rule_out_of_time_refuses_the_masked_export() {
    let mut cast = recorder();
    cast.write_output_at(ms(1), format!("token {TOKEN}\r\n").as_bytes());
    let limits = crate::cast_redact::Limits {
        max_bytes: crate::redaction::MAX_INPUT_BYTES,
        budget: Duration::ZERO,
    };
    let result = crate::cast_redact::mask_with(&cast.events, "", limits);
    assert!(matches!(result, Err(CastError::Refused { .. })));
    // A title is masked under the same budget.
    let titled = crate::cast_redact::mask_with(&[], "a title", limits);
    assert!(matches!(titled, Err(CastError::Refused { .. })));
}

#[test]
fn a_masking_that_grows_the_text_past_the_cap_is_refused_not_cut() {
    let text = "password=abcdefgh12\n";
    let mut cast = recorder();
    cast.write_output_at(ms(1), text.as_bytes());
    let limits = crate::cast_redact::Limits {
        max_bytes: text.len(),
        budget: crate::redaction::RULE_TIME_BUDGET,
    };
    let result = crate::cast_redact::mask_with(&cast.events, "", limits);
    assert!(
        matches!(result, Err(CastError::TooLarge)),
        "{:?}",
        result.map(|r| r.1)
    );
}

#[test]
fn the_cap_is_reported_once_and_only_by_the_write_that_reached_it() {
    let mut cast = CastRecorder::with_limits(80, 24, "", 4, 100);
    assert!(!cast.write_output_at(ms(1), b"ab"));
    assert!(cast.write_output_at(ms(2), b"cdef"), "reached here");
    assert!(!cast.write_output_at(ms(3), b"more"), "said once");
    assert!(!cast.write_resize_at(ms(4), 5, 5));
    let mut events = CastRecorder::with_limits(80, 24, "", 1000, 1);
    assert!(!events.write_output_at(ms(1), b"a"));
    assert!(events.write_resize_at(ms(2), 5, 5));
    assert!(!events.write_resize_at(ms(3), 6, 6));
}

#[test]
fn the_file_name_comes_from_the_title_the_header_holds() {
    let mut cast = CastRecorder::new(80, 24, &format!("deploy {TOKEN}"));
    cast.write_output_at(ms(1), b"x");
    let file = cast.to_file(true).expect("masks");
    assert!(!file.title.contains(TOKEN));
    assert!(!export_file_name(&file.title, UNIX_EPOCH).contains(TOKEN));
    assert!(
        cast.to_file(false)
            .expect("serializes")
            .title
            .contains(TOKEN)
    );
}
