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

//! What a connection says its key exchange agreed on, against the in-process server.

mod common;

use std::sync::Arc;

use common::{PASSWORD, STEP_TIMEOUT, ScriptedPrompter, Spec, options_trusting, profile, start};
use heimdall_ssh::{Negotiated, establish};
use russh::Preferred;
use tokio_util::sync::CancellationToken;

async fn negotiated(legacy: bool) -> Negotiated {
    let server = start(Spec {
        legacy_only: legacy,
        ..Spec::default()
    })
    .await;
    let dir = tempfile::tempdir().expect("dir");
    let options = options_trusting(dir.path(), server.port, "host-ed25519");
    let prompter = Arc::new(ScriptedPrompter::passwords(&[PASSWORD]));
    let mut profile = profile(server.port, None);
    profile.legacy_algorithms = legacy;
    let connection = tokio::time::timeout(
        STEP_TIMEOUT,
        establish(&profile, &options, prompter, CancellationToken::new()),
    )
    .await
    .expect("in time")
    .expect("connected");
    assert_eq!(
        connection.account(),
        Some(format!("{}@127.0.0.1:{}", common::USER, server.port).as_str())
    );
    connection.downgrade().negotiated().expect("negotiated")
}

#[tokio::test]
async fn a_connection_names_what_it_negotiated() {
    let agreed = negotiated(false).await;
    assert_eq!(agreed.kex, Preferred::DEFAULT.kex[0].as_ref());
    assert_eq!(agreed.cipher, Preferred::DEFAULT.cipher[0].as_ref());
    assert_eq!(agreed.host_key, "ssh-ed25519");
    assert_eq!(agreed.client_compression, "none");
    assert!(agreed.strict_kex);
    assert!(agreed.server.starts_with("SSH-2.0-"));
    assert!(!format!("{agreed:?}").contains("SSH-2.0-"), "not logged");
}

#[tokio::test]
async fn a_legacy_connection_names_its_old_algorithms() {
    let agreed = negotiated(true).await;
    assert!(agreed.cipher.ends_with("-cbc"), "{}", agreed.cipher);
    assert!(agreed.client_mac.contains("sha1"), "{}", agreed.client_mac);
}
