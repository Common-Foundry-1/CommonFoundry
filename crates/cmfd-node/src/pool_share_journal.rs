//! Shares recorded since the last full snapshot of the pool ledger.
//!
//! An accepted or rejected share changes a few counters, yet a snapshot holds
//! the whole share window. Shares are therefore appended to a small file, and
//! the full ledger is written for everything else and about once a minute.
//! Opening the ledger applies the shares saved after its latest snapshot.

use super::*;

const POOL_SHARE_JOURNAL_FILE: &str = "pool-ledger-shares-v1.jsonl";
const POOL_SHARE_JOURNAL_FORMAT_VERSION: u16 = 1;
const POOL_SHARE_JOURNAL_DOMAIN: &str = "CMFD/POOL/LEDGER-SHARES/V1";
/// A full snapshot follows once this many shares were appended, or this long
/// after the first of them.
pub(super) const POOL_SHARE_JOURNAL_MAX_SHARES: usize = 4_096;
pub(super) const POOL_SHARE_JOURNAL_MAX_AGE: Duration = Duration::from_secs(60);
const POOL_SHARE_JOURNAL_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// One share as the ledger records it. The same code applies it when the share
/// arrives and when the ledger is opened again.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum ShareRecord {
    Accepted {
        session_id: u64,
        /// Test credit; zero when rewards follow the share window.
        atoms: u64,
        /// Set when the share enters the reward window.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        share_target: Option<[u8; 32]>,
        at_unix_seconds: u64,
    },
    Rejected {
        session_id: u64,
        stale: bool,
    },
}

impl ShareRecord {
    pub(super) fn session_id(&self) -> u64 {
        match self {
            Self::Accepted { session_id, .. } | Self::Rejected { session_id, .. } => *session_id,
        }
    }

    pub(super) fn apply(&self, ledger: &mut Ledger) -> Result<(), PoolError> {
        match *self {
            Self::Accepted {
                session_id,
                atoms,
                share_target,
                at_unix_seconds,
            } => {
                if let Some(share_target) = share_target {
                    append_pplns_share(ledger, session_id, share_target)?;
                }
                apply_accepted_share_credit(ledger, session_id, atoms, false, at_unix_seconds)
            }
            Self::Rejected { session_id, stale } => apply_rejected_share(ledger, session_id, stale),
        }
    }
}

/// First line of the file: the snapshot its shares follow.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JournalHeader {
    format_version: u16,
    generation: u64,
    payload_blake3: [u8; 32],
}

/// Every further line: the shares of one durable write.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JournalBatch {
    /// Ledger generation after these shares.
    generation: u64,
    shares: Vec<ShareRecord>,
    check: [u8; 32],
}

/// Each check covers the previous one, so a line can be neither changed,
/// removed from the middle, nor moved to another ledger.
fn batch_check(
    previous: [u8; 32],
    generation: u64,
    shares: &[ShareRecord],
) -> Result<[u8; 32], PoolError> {
    let bytes = serde_json::to_vec(shares)?;
    let mut hasher = blake3::Hasher::new_derive_key(POOL_SHARE_JOURNAL_DOMAIN);
    hasher.update(&previous);
    hasher.update(&generation.to_le_bytes());
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(&bytes);
    Ok(*hasher.finalize().as_bytes())
}

/// The check before the first line: the snapshot's own identity.
fn base_check(generation: u64, payload_blake3: [u8; 32]) -> Result<[u8; 32], PoolError> {
    batch_check(payload_blake3, generation, &[])
}

/// What was appended since the latest durable snapshot.
#[derive(Default)]
pub(super) struct ShareJournal {
    /// Generation and digest of that snapshot; `None` before the first one.
    base: Option<(u64, [u8; 32])>,
    generation: u64,
    check: [u8; 32],
    shares: usize,
    /// Open once the first shares after the snapshot were appended.
    file: Option<(std::fs::File, Instant)>,
}

impl ShareJournal {
    /// Called once a snapshot is durable: the file's shares are part of it
    /// now, and the next append replaces the file.
    pub(super) fn restart(
        &mut self,
        generation: u64,
        payload_blake3: [u8; 32],
    ) -> Result<(), PoolError> {
        *self = Self {
            base: Some((generation, payload_blake3)),
            generation,
            check: base_check(generation, payload_blake3)?,
            shares: 0,
            file: None,
        };
        Ok(())
    }

    pub(super) fn is_empty(&self) -> bool {
        self.shares == 0
    }

    #[cfg(test)]
    pub(super) fn pretend_appended(&mut self, shares: usize) {
        self.shares = shares;
    }

    #[cfg(test)]
    pub(super) fn pretend_older_by(&mut self, age: Duration) {
        let (_, started) = self.file.as_mut().expect("shares were appended");
        *started = started.checked_sub(age).expect("the clock is old enough");
    }

    /// Whether the next write must be a full snapshot.
    pub(super) fn needs_snapshot(&self, new_shares: usize) -> bool {
        self.base.is_none()
            || self.shares + new_shares > POOL_SHARE_JOURNAL_MAX_SHARES
            || self
                .file
                .as_ref()
                .is_some_and(|(_, started)| started.elapsed() >= POOL_SHARE_JOURNAL_MAX_AGE)
    }

    /// Appends the shares that lead to `generation`; durable on return.
    pub(super) fn append(
        &mut self,
        directory: &Path,
        generation: u64,
        shares: Vec<ShareRecord>,
    ) -> Result<(), PoolError> {
        let Some((base_generation, payload_blake3)) = self.base else {
            return Err(PoolError::LedgerCorrupt(
                "shares cannot be saved before the first snapshot".into(),
            ));
        };
        if shares.is_empty() || self.generation.checked_add(shares.len() as u64) != Some(generation)
        {
            return Err(PoolError::LedgerCorrupt(
                "saved shares do not lead to the ledger generation".into(),
            ));
        }
        let check = batch_check(self.check, generation, &shares)?;
        let count = shares.len();
        let mut line = serde_json::to_vec(&JournalBatch {
            generation,
            shares,
            check,
        })?;
        line.push(b'\n');
        if let Some((file, _)) = &mut self.file {
            file.write_all(&line)?;
            file.sync_data()?;
        } else {
            let path = directory.join(POOL_SHARE_JOURNAL_FILE);
            require_regular_file(&path)?;
            let mut bytes = serde_json::to_vec(&JournalHeader {
                format_version: POOL_SHARE_JOURNAL_FORMAT_VERSION,
                generation: base_generation,
                payload_blake3,
            })?;
            bytes.push(b'\n');
            bytes.extend_from_slice(&line);
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            sync_ledger_directory(directory)?;
            self.file = Some((file, Instant::now()));
        }
        self.generation = generation;
        self.check = check;
        self.shares += count;
        Ok(())
    }
}

/// The shares in the file, each line checked.
struct SavedShares {
    base_generation: u64,
    base_payload_blake3: [u8; 32],
    generation: u64,
    shares: Vec<ShareRecord>,
}

fn require_regular_file(path: &Path) -> Result<bool, PoolError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => Ok(true),
        Ok(_) => Err(PoolError::LedgerCorrupt(
            "the saved shares must be a regular file".into(),
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn read_saved_shares(directory: &Path) -> Result<Option<SavedShares>, PoolError> {
    let path = directory.join(POOL_SHARE_JOURNAL_FILE);
    if !require_regular_file(&path)? {
        return Ok(None);
    }
    let corrupt = |reason: &str| PoolError::LedgerCorrupt(format!("{}: {reason}", path.display()));
    let mut bytes = Vec::new();
    std::fs::File::open(&path)?
        .take(POOL_SHARE_JOURNAL_MAX_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > POOL_SHARE_JOURNAL_MAX_BYTES {
        return Err(corrupt("oversized"));
    }
    // A write that was cut off has no line end. No miner was told that its
    // shares were accepted.
    let Some(end) = bytes.iter().rposition(|byte| *byte == b'\n') else {
        return Ok(None);
    };
    let mut lines = bytes[..end].split(|byte| *byte == b'\n');
    let header: JournalHeader = serde_json::from_slice(lines.next().unwrap_or_default())
        .map_err(|_| corrupt("invalid first line"))?;
    if header.format_version != POOL_SHARE_JOURNAL_FORMAT_VERSION {
        return Err(corrupt("unsupported format"));
    }
    let mut saved = SavedShares {
        base_generation: header.generation,
        base_payload_blake3: header.payload_blake3,
        generation: header.generation,
        shares: Vec::new(),
    };
    let mut check = base_check(header.generation, header.payload_blake3)?;
    for line in lines {
        let batch: JournalBatch =
            serde_json::from_slice(line).map_err(|_| corrupt("invalid line"))?;
        check = batch_check(check, batch.generation, &batch.shares)?;
        if batch.check != check
            || batch.shares.is_empty()
            || saved.generation.checked_add(batch.shares.len() as u64) != Some(batch.generation)
        {
            return Err(corrupt("a line was changed or is missing"));
        }
        saved.generation = batch.generation;
        saved.shares.extend(batch.shares);
    }
    Ok(Some(saved))
}

impl LedgerStore {
    /// The shares saved after the snapshot `guard` names, if any.
    fn shares_after(&self, guard: Option<&LedgerGuard>) -> Result<Vec<ShareRecord>, PoolError> {
        let Some(saved) = read_saved_shares(&self.directory)? else {
            return Ok(Vec::new());
        };
        let Some(guard) = guard else {
            return Err(PoolError::LedgerCorrupt(
                "shares are saved for a ledger that is missing".into(),
            ));
        };
        if saved.base_generation == guard.generation
            && saved.base_payload_blake3 == guard.payload_blake3
        {
            return Ok(saved.shares);
        }
        // Left from before the latest snapshot, which includes them. Only an
        // older pool version, which does not know the file, can have written
        // one without them, and that cannot be told apart here.
        if saved.base_generation < guard.generation && saved.generation <= guard.generation {
            return Ok(Vec::new());
        }
        Err(PoolError::LedgerCorrupt(format!(
            "{POOL_SHARE_JOURNAL_FILE} belongs to another state of this ledger, as after running an older pool version or restoring single files; see docs/pool-deep-reorg-policy.md"
        )))
    }

    /// Applies the shares saved after the loaded snapshot; returns whether
    /// there were any.
    pub(super) fn recover_shares(&self, ledger: &mut Ledger) -> Result<bool, PoolError> {
        let guard = self.load_guard()?;
        let shares = self.shares_after(guard.as_ref())?;
        for share in &shares {
            share.apply(ledger)?;
            ledger.generation = ledger.generation.checked_add(1).ok_or_else(|| {
                PoolError::LedgerCorrupt("ledger generation exhausted".to_owned())
            })?;
        }
        if let Some(guard) = guard {
            self.journal
                .lock()
                .map_err(|_| PoolError::SharedStatePoisoned)?
                .restart(guard.generation, guard.payload_blake3)?;
        }
        Ok(!shares.is_empty())
    }

    /// Refuses a ledger whose latest shares are not in its snapshot yet.
    pub(super) fn require_no_saved_shares(&self) -> Result<(), PoolError> {
        if self.shares_after(self.load_guard()?.as_ref())?.is_empty() {
            return Ok(());
        }
        Err(PoolError::Reconciliation(
            "the pool did not stop cleanly and its latest shares are not in the snapshot; start and stop it once with its own version first".into(),
        ))
    }

    /// Makes `ledger` durable: as appended shares when nothing else changed,
    /// otherwise as a full snapshot.
    pub(super) fn save(
        &self,
        ledger: &Ledger,
        shares: Vec<ShareRecord>,
        only_shares: bool,
    ) -> Result<(), PoolError> {
        let mut journal = self
            .journal
            .lock()
            .map_err(|_| PoolError::SharedStatePoisoned)?;
        if only_shares && !journal.needs_snapshot(shares.len()) {
            return journal.append(&self.directory, ledger.generation, shares);
        }
        drop(journal);
        self.persist(ledger)
    }
}
