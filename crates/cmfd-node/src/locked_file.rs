//! A file held under an exclusive OS lock.
use fs2::FileExt;
use std::{fs::File, io, ops::Deref};

/// Holds the lock until dropped. The OS also releases it when the process
/// exits or dies.
#[derive(Debug)]
pub struct LockedFile(File);

impl LockedFile {
    /// Locks `file` without waiting. When another holder has it, the error is
    /// [`fs2::lock_contended_error`].
    pub fn try_lock(file: File) -> io::Result<Self> {
        FileExt::try_lock_exclusive(&file)?;
        Ok(Self(file))
    }
}

impl Deref for LockedFile {
    type Target = File;

    fn deref(&self) -> &File {
        &self.0
    }
}

impl Drop for LockedFile {
    /// Closing the file is not enough: a child process that another thread
    /// is starting holds a copy of the handle until its exec, and the lock
    /// would last as long as that copy.
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;

    #[test]
    fn releasing_the_lock_does_not_wait_for_copies_of_its_handle() {
        let mut id = [0u8; 16];
        getrandom::fill(&mut id).unwrap();
        let path = std::env::temp_dir().join(format!("cmfd-locked-file-{}", hex::encode(id)));
        let open = || {
            OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&path)
                .unwrap()
        };
        let held = LockedFile::try_lock(open()).unwrap();
        // What a child process being started holds until its exec.
        let copy = held.try_clone().unwrap();
        let refused = LockedFile::try_lock(open()).unwrap_err();
        assert_eq!(
            refused.raw_os_error(),
            fs2::lock_contended_error().raw_os_error()
        );
        drop(held);
        let again = LockedFile::try_lock(open()).unwrap();
        // Closing the old copy leaves the new holder's lock alone.
        drop(copy);
        assert!(LockedFile::try_lock(open()).is_err());
        drop(again);
        std::fs::remove_file(path).unwrap();
    }
}
