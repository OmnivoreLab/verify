//! The release-log bucket over S3 (caphub-s3) as this crate's [`ObjectStore`].
//!
//! caphub-s3's PUT answers Created, AlreadySame (an earlier attempt landed) or Conflict. The
//! publish loop treats the last two as a taken key and reads the log again: our own bytes are
//! then found as landed, other bytes move the free key on (FORMATS §24.6).

use caphub_s3::client::{Put as S3Put, S3Client, S3Error};
use pb_releaselog::StoredEntry;

use crate::store::{ArchivePut, ObjectStore, Put, StoreError};

pub struct S3Store {
    client: S3Client,
}

impl S3Store {
    pub fn new(client: S3Client) -> Self {
        S3Store { client }
    }
}

fn map(e: S3Error) -> StoreError {
    match e {
        S3Error::Transient(m) => StoreError::Io(m),
        S3Error::Fatal(m) => StoreError::Refused(m),
    }
}

impl ObjectStore for S3Store {
    fn entry(&self, key: &str) -> Result<StoredEntry, StoreError> {
        self.client.stored_entry(key).map_err(map)
    }

    fn put_if_absent(&self, key: &str, bytes: &[u8]) -> Result<Put, StoreError> {
        Ok(match self.client.put_if_absent(key, bytes).map_err(map)? {
            S3Put::Created => Put::Created,
            S3Put::AlreadySame | S3Put::Conflict => Put::Exists,
        })
    }

    fn put_archive_if_absent(&self, key: &str, bytes: &[u8]) -> Result<ArchivePut, StoreError> {
        Ok(
            match self
                .client
                .put_attestation_if_absent(key, bytes)
                .map_err(map)?
            {
                S3Put::Created => ArchivePut::Created,
                S3Put::AlreadySame => ArchivePut::AlreadySame,
                S3Put::Conflict => ArchivePut::Conflict,
            },
        )
    }
}
