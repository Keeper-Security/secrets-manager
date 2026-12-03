// -*- coding: utf-8 -*-
//  _  __
// | |/ /___ ___ _ __  ___ _ _ (R)
// | ' </ -_) -_) '_ \/ -_) '_|
// |_|\_\___\___| .__/\___|_|
//              |_|
//
// Keeper Secrets Manager
// Copyright 2024 Keeper Security Inc.
// Contact: sm@keepersecurity.com
//

use serde::{Deserialize, Serialize};
use std::fmt;
use std::ops::Deref;

/// Key material whose `Debug` output never contains the bytes.
///
/// Every record, folder, file and transmission key field uses this type, so a
/// `{:?}` on a struct that holds one prints `SecretBytes(<redacted>)` even if a
/// later change derives `Debug` on that struct. Do not replace the `Debug`
/// impl with a derive. Serialization stays transparent so the stored and wire
/// formats do not change.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        SecretBytes(bytes)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.0
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes(<redacted>)")
    }
}

impl Deref for SecretBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for SecretBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for SecretBytes {
    fn from(bytes: Vec<u8>) -> Self {
        SecretBytes(bytes)
    }
}

impl From<&[u8]> for SecretBytes {
    fn from(bytes: &[u8]) -> Self {
        SecretBytes(bytes.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_is_redacted_and_serde_is_transparent() {
        let key = SecretBytes::new(vec![241, 242]);
        assert!(!format!("{key:?}").contains("241"));
        assert_eq!(serde_json::to_string(&key).unwrap(), "[241,242]");
        let back: SecretBytes = serde_json::from_str("[241,242]").unwrap();
        assert_eq!(back.as_slice(), &[241, 242]);
    }
}
