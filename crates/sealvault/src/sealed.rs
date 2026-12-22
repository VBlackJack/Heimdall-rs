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

//! A secret as the open vault keeps it in memory: sealed with AES-256-GCM under a key of
//! this run, a fresh nonce for each, the entry's name authenticated, so that a value read
//! under another name does not open.

use crate::Error;
use crate::aead::{self, FreshNonce, Key, NONCE_LEN, TAG_LEN};
use crate::secret::SecretBytes;

/// One sealed value. Neither `Clone` nor `Debug`: it is only moved, and never shown.
pub struct Sealed {
    pub(crate) nonce: [u8; NONCE_LEN],
    /// The ciphertext, then its tag.
    pub(crate) bytes: Vec<u8>,
}

impl Sealed {
    /// `value` of the entry `name`, sealed under `key`.
    pub fn new(key: &Key, name: &str, value: &[u8]) -> Result<Self, Error> {
        let nonce = FreshNonce::random()?;
        let written = nonce.bytes();
        let bytes = aead::seal(key, nonce, value, name.as_bytes())?;
        Ok(Self {
            nonce: written,
            bytes,
        })
    }

    /// The value, in a buffer wiped on drop.
    pub fn open(&self, key: &Key, name: &str) -> Result<SecretBytes, Error> {
        aead::open(key, &self.nonce, &self.bytes, name.as_bytes())
    }

    /// How many bytes the value holds, told without opening it.
    pub fn value_len(&self) -> usize {
        self.bytes.len().saturating_sub(TAG_LEN)
    }
}
