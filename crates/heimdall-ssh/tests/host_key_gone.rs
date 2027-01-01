/*
 * Copyright 2027 Julien Bombled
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

//! A known server that no longer offers its recorded host key type is told apart from one
//! that lacks something else, or still offers its key.

mod common;

use std::sync::Arc;

use common::{
    PASSWORD, STEP_TIMEOUT, ScriptedPrompter, Spec, TestServer, options_trusting, profile, start,
};
use heimdall_ssh::{Algorithm, ConnectError, connect};
use tokio_util::sync::CancellationToken;

async fn refused(server: &TestServer, recorded: &str) -> ConnectError {
    let dir = tempfile::tempdir().expect("dir");
    let options = options_trusting(dir.path(), server.port, recorded);
    let prompter = Arc::new(ScriptedPrompter::passwords(&[PASSWORD]));
    let connected = tokio::time::timeout(
        STEP_TIMEOUT,
        connect(
            &profile(server.port, None),
            &options,
            prompter,
            CancellationToken::new(),
        ),
    )
    .await
    .expect("in time");
    let Err(error) = connected else {
        panic!("expected a refusal");
    };
    error
}

#[tokio::test]
async fn no_common_key_exchange_is_not_a_missing_host_key() {
    let server = start(Spec {
        kex: Some(vec![russh::kex::DH_G14_SHA1]),
        ..Spec::default()
    })
    .await;
    let error = refused(&server, "host-ed25519").await;
    assert!(matches!(error, ConnectError::Protocol(_)), "{error:?}");
}

#[tokio::test]
async fn a_recorded_rsa_key_still_offered_with_sha1_is_not_a_missing_one() {
    let server = start(Spec {
        host_keys: vec!["host-rsa-2048"],
        key_algorithms: Some(vec![Algorithm::Rsa { hash: None }]),
        ..Spec::default()
    })
    .await;
    let error = refused(&server, "host-rsa-2048").await;
    assert!(matches!(error, ConnectError::Protocol(_)), "{error:?}");
}
