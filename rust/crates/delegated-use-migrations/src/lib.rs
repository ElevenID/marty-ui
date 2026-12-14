//! PostgreSQL schema migrations shared by runtime schema checks and the owner CLI.

use sha2::{Digest, Sha256};

pub mod delegated_authority;
pub mod machine_credential_source;

#[derive(Debug)]
pub enum MigrationError {
    Database,
    ChecksumMismatch,
}

pub fn checksum(sql: &str) -> String {
    format!("sha256:{:x}", Sha256::digest(sql.as_bytes()))
}
