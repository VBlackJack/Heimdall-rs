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

use super::*;

fn target(host: &str, port: u16, path: AuditPath) -> AuditTarget {
    AuditTarget {
        name: host.to_owned(),
        host: host.to_owned(),
        port,
        path,
    }
}

fn via(id: &str) -> AuditPath {
    AuditPath::Via {
        gateway: ProfileId::new(id),
        name: id.to_owned(),
        chain: Vec::new(),
    }
}

fn report(kex: &str) -> Box<Report> {
    Box::new(audit::evaluate(&audit::KexInitSnapshot {
        host: "a".to_owned(),
        port: 22,
        server_banner: "SSH-2.0-x".to_owned(),
        key_exchange: kex.split(',').map(str::to_owned).collect(),
        host_keys: vec!["ssh-ed25519".to_owned()],
        encryption_c2s: Vec::new(),
        encryption_s2c: Vec::new(),
        mac_c2s: Vec::new(),
        mac_s2c: Vec::new(),
        compression_c2s: Vec::new(),
        compression_s2c: Vec::new(),
    }))
}

#[test]
fn a_server_named_twice_by_one_route_is_read_once() {
    let mut batch = Batch::default();
    let job = batch.prepare(
        vec![
            target("A", 22, AuditPath::Direct),
            target("a", 22, AuditPath::Direct),
            target("a", 2222, AuditPath::Direct),
            target("p", 22, AuditPath::Proxy),
        ],
        |_| None,
    );
    assert_eq!(job.direct.len(), 2);
    assert!(job.direct.iter().any(|probe| probe.rows == [0, 1]));
    assert!(matches!(
        batch.rows[3].outcome,
        Some(Err(RowFailure::Proxy))
    ));
}

#[test]
fn a_server_behind_a_gateway_that_cannot_be_found_is_never_read_directly() {
    let mut batch = Batch::default();
    let job = batch.prepare(
        vec![
            target("a", 22, via("gone")),
            target("b", 22, AuditPath::Missing(ProfileId::new("g"))),
        ],
        |_| None,
    );
    assert!(job.direct.is_empty() && job.routed.is_empty());
    for row in &batch.rows {
        assert!(matches!(row.outcome, Some(Err(RowFailure::Missing))));
    }
}

#[test]
fn a_stop_keeps_the_rows_read_and_lets_later_answers_go() {
    let mut batch = Batch::default();
    batch.prepare(
        vec![
            target("a", 22, AuditPath::Direct),
            target("b", 22, AuditPath::Direct),
        ],
        |_| None,
    );
    let (run, _) = batch.run.begin();
    batch.event(
        run,
        BatchEvent::Read(vec![0], Ok(report("curve25519-sha256"))),
    );
    assert_eq!(batch.rows[0].drift, Drift::New);
    batch.gate();
    batch.event(
        run,
        BatchEvent::Read(vec![1], Ok(report("curve25519-sha256"))),
    );
    assert!(batch.rows[0].report().is_some());
    assert!(matches!(
        batch.rows[1].outcome,
        Some(Err(RowFailure::Locked))
    ));
    let csv = batch.csv();
    assert!(csv.contains("\"stopped by the lock\""), "{csv}");
}

#[test]
fn a_reference_is_replaced_only_when_asked() {
    let mut batch = Batch::default();
    let read = |batch: &mut Batch, kex| {
        batch.prepare(vec![target("a", 22, AuditPath::Direct)], |_| None);
        let (run, _) = batch.run.begin();
        batch.event(run, BatchEvent::Read(vec![0], Ok(report(kex))));
        batch.event(run, BatchEvent::Finished);
        batch.rows[0].drift
    };
    let strict = "curve25519-sha256,kex-strict-s-v00@openssh.com";
    assert_eq!(read(&mut batch, strict), Drift::New);
    assert_eq!(read(&mut batch, "curve25519-sha256"), Drift::Regressed);
    assert_eq!(read(&mut batch, "curve25519-sha256"), Drift::Regressed);
    batch.use_as_reference(0);
    assert_eq!(batch.rows[0].drift, Drift::Same);
    assert_eq!(read(&mut batch, strict), Drift::Improved);
}

#[test]
fn a_lock_stops_the_single_audit_and_says_so() {
    use super::super::{Applied, SshServerAuditPane};

    let mut pane = SshServerAuditPane::default();
    pane.apply(SshServerAuditMessage::HostChanged("srv.corp".to_owned()));
    let Applied::Probe { run, .. } = pane.apply(SshServerAuditMessage::Audit) else {
        panic!("a probe to run");
    };
    pane.gate();
    assert!(!pane.auditing && pane.handle.is_none());
    assert!(pane.error.is_some(), "said");
    pane.apply(SshServerAuditMessage::Finished(
        run,
        Ok(report("curve25519-sha256")),
    ));
    assert!(pane.report.is_none(), "a late answer is let go");
}
