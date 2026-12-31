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

//! The audit of several SSH servers: what changed since the reference of each, and the CSV
//! of the rows, as the C# `FormatBatchCsvReport`.
//!
//! Unlike the C#, no baseline is stored: the reference of a server is its first result of
//! the tool tab, replaced only when asked. A lost verdict is a regression whatever was
//! gained with it, where the C# score can call that unchanged.

use std::collections::{BTreeMap, BTreeSet};

use super::csv_cell;
use super::ssh_server_audit::{Grade, Report};
use crate::profile::ProfileId;

/// The header of the batch CSV: the C# columns, then the route and the algorithms.
const BATCH_CSV_HEADER: &str = "Name,Host,Port,Gateway,Status,Grade,Drift,AnssiCompliant,\
PostQuantumKex,StrictKex,Banner,FindingsCount,Error,Route,Algorithms";

/// Between two algorithms of the `Algorithms` column.
const ALGORITHM_SEPARATOR: &str = "; ";

/// What the `Status` column says of a row with a report, as the C#.
const STATUS_OK: &str = "OK";

/// What the `Status` column says of a row without one, as the C#.
const STATUS_ERROR: &str = "ERROR";

/// How a result compares with the reference of its server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Drift {
    /// A lower grade, or ANSSI, post-quantum or strict KEX lost.
    Regressed,
    /// A higher grade or a verdict gained, and nothing lost.
    Improved,
    /// The same verdicts over other algorithms.
    Changed,
    /// The same verdicts and algorithms.
    Same,
    /// No reference yet: this result becomes it.
    New,
    /// No result to compare: the probe failed or was not made.
    NotCompared,
}

impl Drift {
    /// The fixed English value of the CSV.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Regressed => "Regressed",
            Self::Improved => "Improved",
            Self::Changed => "Changed",
            Self::Same => "Same",
            Self::New => "New",
            Self::NotCompared => "Not compared",
        }
    }
}

/// The place of a grade, the best highest.
const fn rank(grade: Grade) -> u8 {
    match grade {
        Grade::APlus => 5,
        Grade::A => 4,
        Grade::B => 3,
        Grade::C => 2,
        Grade::D => 1,
        Grade::F => 0,
    }
}

/// What a report offers, whatever the order the server lists it in.
fn offered(report: &Report) -> BTreeSet<(&'static str, &str)> {
    report
        .algorithms
        .iter()
        .map(|a| (a.category.name(), a.name.as_str()))
        .collect()
}

/// How `now` compares with `reference`.
#[must_use]
pub fn compare(reference: &Report, now: &Report) -> Drift {
    let verdicts = |r: &Report| {
        [
            r.is_anssi_compliant,
            r.has_post_quantum_kex,
            r.has_strict_kex,
        ]
    };
    let (before, after) = (verdicts(reference), verdicts(now));
    let lost = before.iter().zip(after).any(|(was, is)| *was && !is);
    let gained = before.iter().zip(after).any(|(was, is)| !*was && is);
    if lost || rank(now.grade) < rank(reference.grade) {
        Drift::Regressed
    } else if gained || rank(now.grade) > rank(reference.grade) {
        Drift::Improved
    } else if offered(reference) == offered(now) {
        Drift::Same
    } else {
        Drift::Changed
    }
}

/// What a reference is of: the server as reached, through a gateway or directly.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ReferenceKey {
    gateway: Option<String>,
    host: String,
    port: u16,
}

impl ReferenceKey {
    /// The key of `host:port` reached through `gateway`; host names ignore case.
    #[must_use]
    pub fn new(gateway: Option<&ProfileId>, host: &str, port: u16) -> Self {
        Self {
            gateway: gateway.map(|id| id.as_str().to_owned()),
            host: host.to_ascii_lowercase(),
            port,
        }
    }
}

/// The references of a tool tab, gone when it closes.
#[derive(Debug, Default)]
pub struct References(BTreeMap<ReferenceKey, Report>);

impl References {
    /// How `report` compares with the reference of `key`; with none, it becomes it. A
    /// reference is never replaced here.
    pub fn judge(&mut self, key: ReferenceKey, report: &Report) -> Drift {
        match self.0.get(&key) {
            Some(reference) => compare(reference, report),
            None => {
                self.0.insert(key, report.clone());
                Drift::New
            }
        }
    }

    /// Makes `report` the reference of `key`, as asked.
    pub fn replace(&mut self, key: ReferenceKey, report: &Report) {
        self.0.insert(key, report.clone());
    }
}

/// A row of the batch as the CSV takes it.
#[derive(Debug, Clone, Copy)]
pub struct BatchRow<'a> {
    /// The session's name, or the typed target.
    pub name: &'a str,
    /// The host.
    pub host: &'a str,
    /// The port.
    pub port: u16,
    /// The gateway's name, empty when direct.
    pub gateway: &'a str,
    /// The route, `direct` or `via` the gateway.
    pub route: &'a str,
    /// What the server offered, when it was read.
    pub report: Option<&'a Report>,
    /// How it compares with its reference.
    pub drift: Drift,
    /// Why it was not read, in fixed English; empty when it was.
    pub error: &'a str,
}

/// The batch CSV: one row per server, every text cell quoted and neutralised against
/// spreadsheet formulas.
#[must_use]
pub fn format_batch_csv(rows: &[BatchRow<'_>], new_line: &str) -> String {
    let mut out = String::from(BATCH_CSV_HEADER);
    out.push_str(new_line);
    for row in rows {
        let report = row.report;
        let algorithms = report.map_or_else(String::new, |r| {
            r.algorithms
                .iter()
                .map(|a| format!("{}: {}", a.category.name(), a.name))
                .collect::<Vec<_>>()
                .join(ALGORITHM_SEPARATOR)
        });
        let cells = [
            csv_cell::quoted(row.name),
            csv_cell::quoted(row.host),
            row.port.to_string(),
            csv_cell::quoted(row.gateway),
            csv_cell::quoted(if report.is_some() {
                STATUS_OK
            } else {
                STATUS_ERROR
            }),
            csv_cell::quoted(report.map_or("", |r| r.grade.letter())),
            csv_cell::quoted(row.drift.name()),
            report.is_some_and(|r| r.is_anssi_compliant).to_string(),
            report.is_some_and(|r| r.has_post_quantum_kex).to_string(),
            report.is_some_and(|r| r.has_strict_kex).to_string(),
            csv_cell::quoted(report.map_or("", |r| r.snapshot.server_banner.as_str())),
            report.map_or(0, |r| r.findings.len()).to_string(),
            csv_cell::quoted(row.error),
            csv_cell::quoted(row.route),
            csv_cell::quoted(&algorithms),
        ];
        out.push_str(&cells.join(","));
        out.push_str(new_line);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::ssh_server_audit::{KexInitSnapshot, evaluate};
    use super::*;

    fn report(kex: &[&str], host_keys: &[&str]) -> Report {
        let names = |list: &[&str]| list.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
        evaluate(&KexInitSnapshot {
            host: "srv".to_owned(),
            port: 22,
            server_banner: "SSH-2.0-x".to_owned(),
            key_exchange: names(kex),
            host_keys: names(host_keys),
            encryption_c2s: names(&["aes256-gcm@openssh.com"]),
            encryption_s2c: names(&["aes256-gcm@openssh.com"]),
            mac_c2s: names(&["hmac-sha2-512-etm@openssh.com"]),
            mac_s2c: names(&["hmac-sha2-512-etm@openssh.com"]),
            compression_c2s: names(&["none"]),
            compression_s2c: names(&["none"]),
        })
    }

    const STRICT: &str = "kex-strict-s-v00@openssh.com";
    const PQ: &str = "mlkem768x25519-sha256";
    const CURVE: &str = "curve25519-sha256";

    #[test]
    fn a_lost_verdict_is_a_regression_whatever_is_gained_with_it() {
        let strict = report(&[CURVE, STRICT], &["ssh-ed25519"]);
        let post_quantum = report(&[PQ, CURVE], &["ssh-ed25519"]);
        assert_eq!(compare(&strict, &post_quantum), Drift::Regressed);
        let both = report(&[PQ, CURVE, STRICT], &["ssh-ed25519"]);
        assert_eq!(compare(&strict, &both), Drift::Improved);
        assert_eq!(compare(&both, &strict), Drift::Regressed);
        assert_eq!(compare(&both, &both), Drift::Same);
        let reordered = report(&[STRICT, CURVE, PQ], &["ssh-ed25519"]);
        assert_eq!(compare(&both, &reordered), Drift::Same);
        let more = report(
            &[PQ, CURVE, STRICT],
            &["ssh-ed25519", "rsa-sha2-512"],
        );
        assert_eq!(compare(&both, &more), Drift::Changed);
    }

    #[test]
    fn the_first_result_is_the_reference_until_another_is_asked_for() {
        let good = report(&[PQ, CURVE, STRICT], &["ssh-ed25519"]);
        let worse = report(&[CURVE], &["ssh-ed25519"]);
        let mut references = References::default();
        let key = ReferenceKey::new(None, "Srv", 22);
        assert_eq!(references.judge(key.clone(), &good), Drift::New);
        assert_eq!(references.judge(key.clone(), &worse), Drift::Regressed);
        assert_eq!(references.judge(key.clone(), &worse), Drift::Regressed);
        assert_eq!(
            references.judge(ReferenceKey::new(None, "srv", 22), &good),
            Drift::Same
        );
        let gateway = ProfileId::new("g");
        assert_eq!(
            references.judge(ReferenceKey::new(Some(&gateway), "srv", 22), &worse),
            Drift::New,
            "another route is another reference"
        );
        references.replace(key.clone(), &worse);
        assert_eq!(references.judge(key, &worse), Drift::Same);
    }

    #[test]
    fn a_row_is_quoted_and_a_failed_one_says_why() {
        let good = report(&[CURVE], &["ssh-ed25519"]);
        let row = BatchRow {
            name: "=cmd",
            host: "srv",
            port: 22,
            gateway: "",
            route: "direct",
            report: Some(&good),
            drift: Drift::New,
            error: "",
        };
        let failed = BatchRow {
            name: "b",
            report: None,
            drift: Drift::NotCompared,
            error: "timeout",
            ..row
        };
        let csv = format_batch_csv(&[row, failed], "\n");
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0].split(',').count(), 15);
        assert!(lines[1].starts_with("\"'=cmd\",\"srv\",22,\"\",\"OK\","), "{csv}");
        assert!(lines[1].contains("curve25519-sha256"), "{csv}");
        assert_eq!(
            lines[2],
            "\"b\",\"srv\",22,\"\",\"ERROR\",\"\",\"Not compared\",false,false,false,\
             \"\",0,\"timeout\",\"direct\",\"\""
        );
    }
}
