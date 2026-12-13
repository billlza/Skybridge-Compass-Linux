//! Private, transactional history. The account key is not stored in SQLite.
use super::{Conversation, Delivery, Error, FollowMode, Letter, Peer, Receipt, Row, normalize};
use crate::crypto::aead::{AeadProvider, AesGcmProvider, EncryptedData};
use crate::p2p::{TrustStore, persistence_lock::acquire_exclusive_persistence_lock};
use rand::RngExt;
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use std::{fs, path::Path, sync::Mutex, time::Duration};
use uuid::Uuid;
use zeroize::Zeroizing;

static STARTUP: Mutex<()> = Mutex::new(());
const DAY: i64 = 86_400_000;
const SWIFT_EPOCH: i64 = 978_307_200_000;

pub(super) struct Store {
    connection: Connection,
    key: Zeroizing<Vec<u8>>,
    owner: String,
}

impl From<rusqlite::Error> for Error {
    fn from(error: rusqlite::Error) -> Self {
        if error
            .sqlite_error()
            .is_some_and(|e| e.extended_code.get() == rusqlite::ffi::SQLITE_CONSTRAINT_TRIGGER)
        {
            Self::Full
        } else {
            Self::Storage
        }
    }
}

impl Store {
    pub(super) fn open(path: &Path, owner: &str) -> Result<Self, Error> {
        let parent = path.parent().ok_or(Error::Storage)?;
        TrustStore::ensure_parent_directory(parent).map_err(|_| Error::Storage)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if parent
                .metadata()
                .map_err(|_| Error::Storage)?
                .permissions()
                .mode()
                & 0o077
                != 0
            {
                return Err(Error::Storage);
            }
        }
        let _startup =
            acquire_exclusive_persistence_lock(path, &STARTUP).map_err(|_| Error::Storage)?;
        let existing = match fs::symlink_metadata(path) {
            Ok(metadata) => {
                TrustStore::validate_store_file(path, &metadata).map_err(|_| Error::Storage)?;
                if metadata.len() == 0 {
                    return Err(Error::Storage);
                }
                true
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(_) => return Err(Error::Storage),
        };
        let entry = crate::auth::credential_entry("SkyBridge Compass paired messages", owner)
            .map_err(|_| Error::Keyring)?;
        let key = match entry.get_secret() {
            Ok(key) => Zeroizing::new(key),
            Err(keyring::Error::NoEntry) if !existing => {
                let mut generated = Zeroizing::new(vec![0u8; 32]);
                rand::rng().fill(generated.as_mut_slice());
                entry.set_secret(&generated).map_err(|_| Error::Keyring)?;
                let stored = Zeroizing::new(entry.get_secret().map_err(|_| Error::Keyring)?);
                if stored != generated {
                    return Err(Error::Keyring);
                }
                stored
            }
            Err(_) => return Err(Error::Keyring),
        };
        if key.len() != 32 {
            return Err(Error::Keyring);
        }
        Self::database(path, owner, key, !existing)
    }

    fn connect(path: &Path) -> Result<Connection, Error> {
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        connection.busy_timeout(Duration::from_secs(3))?;
        connection.execute_batch(
            "PRAGMA synchronous=FULL; PRAGMA secure_delete=ON; PRAGMA trusted_schema=OFF;",
        )?;
        Ok(connection)
    }

    fn validate(tx: &Transaction<'_>) -> Result<(), Error> {
        for (query, expected) in [
            ("PRAGMA application_id", 1396855879),
            ("PRAGMA user_version", 1),
            ("SELECT count(*) FROM changes", 1),
        ] {
            if tx.query_row(query, [], |row| row.get::<_, i32>(0))? != expected {
                return Err(Error::Storage);
            }
        }
        Ok(())
    }

    pub(super) fn database(
        path: &Path,
        owner: &str,
        key: Zeroizing<Vec<u8>>,
        create: bool,
    ) -> Result<Self, Error> {
        if create {
            // Build the empty schema separately under the startup lock. A crash or
            // failed schema write must never masquerade as an existing history.
            let parent = path.parent().ok_or(Error::Storage)?;
            let staged = tempfile::NamedTempFile::new_in(parent).map_err(|_| Error::Storage)?;
            {
                let mut db = Self::connect(staged.path())?;
                let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                tx.execute_batch(include_str!("schema.sql"))?;
                Self::validate(&tx)?;
                tx.commit()?;
                db.close().map_err(|_| Error::Storage)?;
            }
            staged.persist_noclobber(path).map_err(|_| Error::Storage)?;
            #[cfg(unix)]
            fs::File::open(parent)
                .and_then(|dir| dir.sync_all())
                .map_err(|_| Error::Storage)?;
        }
        let mut connection = Self::connect(path)?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::validate(&tx)?;
        tx.commit()?;
        Ok(Self {
            connection,
            key,
            owner: owner.to_owned(),
        })
    }

    pub(super) fn write<T>(
        &mut self,
        peer: &Peer,
        now: i64,
        check: impl Fn() -> Result<(), Error>,
        operation: impl FnOnce(&mut History<'_>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        check()?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE inbox SET state=5,attempt=NULL,due=0 WHERE state IN (1,2) AND created<=?1",
            [now - DAY],
        )?;
        tx.execute("UPDATE inbox SET state=CASE WHEN attempts>=5 THEN 4 ELSE 1 END,attempt=NULL,due=due+(30000 << (attempts-1)) WHERE state=2 AND due<=?1",[now])?;
        let answer = operation(&mut History {
            tx: &tx,
            key: &self.key,
            owner: &self.owner,
            peer: &peer.digest,
            now,
        })?;
        check()?;
        tx.commit()?;
        Ok(answer)
    }
}

pub(super) struct History<'a> {
    tx: &'a Transaction<'a>,
    key: &'a [u8],
    owner: &'a str,
    peer: &'a str,
    now: i64,
}

impl History<'_> {
    fn date(&self) -> f64 {
        (self.now - SWIFT_EPOCH) as f64 / 1000.0
    }
    fn context(&self, id: Uuid, incoming: bool) -> String {
        format!(
            "paired-text/v1/{}/{}/{id}/{incoming}",
            self.owner, self.peer
        )
    }
    fn decode(&self, id: &str, bytes: Vec<u8>, incoming: bool) -> Result<Letter, Error> {
        let id = Uuid::parse_str(id).map_err(|_| Error::Storage)?;
        let data = EncryptedData::from_bytes(&bytes, 12).ok_or(Error::Storage)?;
        let sealed = Zeroizing::new(
            AesGcmProvider::new()
                .decrypt(self.key, &data, self.context(id, incoming).as_bytes())
                .map_err(|_| Error::Storage)?,
        );
        let letter: Letter = serde_json::from_slice(&sealed).map_err(|_| Error::Storage)?;
        if letter.id != id || letter.attempt.is_some() || letter.text != normalize(&letter.text)? {
            return Err(Error::Storage);
        }
        Ok(letter)
    }

    fn insert(&self, letter: &Letter, state: Delivery) -> Result<(), Error> {
        let raw = Zeroizing::new(serde_json::to_vec(letter).map_err(|_| Error::Invalid)?);
        let body = AesGcmProvider::new()
            .encrypt(
                self.key,
                &raw,
                self.context(letter.id, state == Delivery::Received)
                    .as_bytes(),
            )
            .map_err(|_| Error::Storage)?
            .to_bytes();
        let n=self.tx.execute("INSERT INTO inbox(id,peer,state,attempts,created,due,body) VALUES(?1,?2,?3,0,?4,?4,?5)",
            params![letter.id.to_string(),self.peer,state as i64,self.now,body])?;
        if n != 1 {
            return Err(Error::Storage);
        }
        Ok(())
    }

    pub(super) fn mode(&self) -> Result<FollowMode, Error> {
        let proof: Option<Vec<u8>> = self
            .tx
            .query_row(
                "SELECT proof FROM grants WHERE peer=?1",
                [self.peer],
                |row| row.get(0),
            )
            .optional()?;
        let Some(sealed) = proof else {
            return Ok(FollowMode::Manual);
        };
        let data = EncryptedData::from_bytes(&sealed, 12).ok_or(Error::Storage)?;
        let context = format!("paired-follow/v1/{}/{}", self.owner, self.peer);
        let raw = AesGcmProvider::new()
            .decrypt(self.key, &data, context.as_bytes())
            .map_err(|_| Error::Storage)?;
        match raw.as_slice() {
            [1] => Ok(FollowMode::Connect),
            [2] => Ok(FollowMode::ConnectWithClipboard),
            _ => Err(Error::Storage),
        }
    }

    pub(super) fn set_mode(&self, mode: FollowMode) -> Result<(), Error> {
        if mode == FollowMode::Manual {
            self.tx
                .execute("DELETE FROM grants WHERE peer=?1", [self.peer])?;
        } else {
            let context = format!("paired-follow/v1/{}/{}", self.owner, self.peer);
            let proof = AesGcmProvider::new()
                .encrypt(self.key, &[mode as u8], context.as_bytes())
                .map_err(|_| Error::Storage)?
                .to_bytes();
            self.tx.execute(
                "INSERT OR REPLACE INTO grants(peer,proof) VALUES(?1,?2)",
                params![self.peer, proof],
            )?;
        }
        if self
            .tx
            .execute("UPDATE changes SET revision=revision+1", [])?
            != 1
        {
            return Err(Error::Storage);
        }
        Ok(())
    }

    pub(super) fn read(&self, after: Option<i64>) -> Result<Option<Conversation>, Error> {
        let revision = self
            .tx
            .query_row("SELECT revision FROM changes", [], |row| row.get(0))?;
        if after == Some(revision) {
            return Ok(None);
        }
        let mut stmt = self
            .tx
            .prepare("SELECT id,state,body FROM inbox WHERE peer=?1 ORDER BY seq LIMIT 501")?;
        let mut rows = stmt.query([self.peer])?;
        let mut items = Vec::new();
        while let Some(row) = rows.next()? {
            if items.len() >= 500 {
                return Err(Error::Storage);
            }
            let state = Delivery::try_from(row.get::<_, i64>(1)?)?;
            let letter = self.decode(
                &row.get::<_, String>(0)?,
                row.get(2)?,
                state == Delivery::Received,
            )?;
            items.push(Row {
                sent_at: letter.timestamp().map_err(|_| Error::Storage)?,
                text: letter.text,
                state,
            });
        }
        Ok(Some(Conversation {
            revision,
            items,
            follow: self.mode()?,
        }))
    }

    pub(super) fn enqueue(&self, text: &str) -> Result<Uuid, Error> {
        let letter = Letter {
            id: Uuid::new_v4(),
            sent_at: self.date(),
            text: normalize(text)?,
            attempt: None,
        };
        self.insert(&letter, Delivery::Queued)?;
        Ok(letter.id)
    }

    pub(super) fn claim(&self) -> Result<Option<Letter>, Error> {
        let Some((id,bytes))=self.tx.query_row(
            "SELECT id,body FROM inbox WHERE peer=?1 AND state=1 AND due<=?2 ORDER BY seq LIMIT 1",
            params![self.peer,self.now],|r|Ok((r.get::<_,String>(0)?,r.get::<_,Vec<u8>>(1)?))).optional()? else{return Ok(None);};
        let mut letter = self.decode(&id, bytes, false)?;
        let attempt = Uuid::new_v4();
        if self.tx.execute("UPDATE inbox SET state=2,attempts=attempts+1,attempt=?1,due=?2 WHERE id=?3 AND peer=?4 AND state=1",
            params![attempt.to_string(),self.now+60_000,id,self.peer])?!=1{return Err(Error::Conflict);}
        letter.attempt = Some(attempt);
        Ok(Some(letter))
    }

    pub(super) fn accept(&self, mut letter: Letter) -> Result<Option<Receipt>, Error> {
        letter.timestamp()?;
        letter.text = normalize(&letter.text)?;
        let attempt = letter.attempt.take();
        let existing = self
            .tx
            .query_row(
                "SELECT peer,state,body FROM inbox WHERE id=?1",
                [letter.id.to_string()],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                    ))
                },
            )
            .optional()?;
        if let Some((peer, state, body)) = existing {
            if peer != self.peer
                || state != 0
                || self.decode(&letter.id.to_string(), body, true)? != letter
            {
                return Err(Error::Conflict);
            }
        } else {
            self.insert(&letter, Delivery::Received)?;
        }
        Ok(attempt.map(|attempt| Receipt {
            message: letter.id,
            attempt,
            received_at: self.date(),
        }))
    }

    pub(super) fn confirm(&self, receipt: &Receipt) -> Result<(), Error> {
        if !receipt.received_at.is_finite() {
            return Err(Error::Invalid);
        }
        let prior=self.tx.query_row("SELECT state,body FROM inbox WHERE id=?1 AND peer=?2 AND state IN (2,3) AND attempt=?3",
            params![receipt.message.to_string(),self.peer,receipt.attempt.to_string()],
            |row|Ok((row.get::<_,i64>(0)?,row.get::<_,Vec<u8>>(1)?))).optional()?.ok_or(Error::Conflict)?;
        self.decode(&receipt.message.to_string(), prior.1, false)?;
        if prior.0 == 3 {
            return Ok(());
        }
        if self.tx.execute(
            "UPDATE inbox SET state=3,due=0 WHERE id=?1 AND peer=?2 AND state=2 AND attempt=?3",
            params![
                receipt.message.to_string(),
                self.peer,
                receipt.attempt.to_string()
            ],
        )? != 1
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}
