//! Guest descriptor numbers and open file descriptions for one task.
use std::{collections::BTreeMap, path::PathBuf};

use super::{EBADF, MAX_FDS};

const EMFILE: u32 = 24;

pub(super) struct OpenFileDescription {
    pub(super) path: PathBuf,
    pub(super) cursor: usize,
    pub(super) flags: u64,
}

struct OpenFile {
    description: OpenFileDescription,
    references: usize,
}

/// Each slot refers to exactly one open file description. The last close
/// releases that description, so both the slots and descriptions stay bounded.
#[derive(Default)]
pub(super) struct DescriptorTable {
    slots: BTreeMap<u64, u64>,
    descriptions: BTreeMap<u64, OpenFile>,
}

impl DescriptorTable {
    fn free_slot(&self) -> Result<u64, u32> {
        (0..MAX_FDS)
            .find(|fd| !self.slots.contains_key(fd))
            .ok_or(EMFILE)
    }

    pub(super) fn insert(&mut self, description: OpenFileDescription) -> Result<u64, u32> {
        let fd = self.free_slot()?;
        let id = (0..MAX_FDS)
            .find(|id| !self.descriptions.contains_key(id))
            .expect("each open file description has at least one slot");
        self.descriptions.insert(
            id,
            OpenFile {
                description,
                references: 1,
            },
        );
        self.slots.insert(fd, id);
        Ok(fd)
    }

    pub(super) fn get(&self, fd: u64) -> Option<&OpenFileDescription> {
        let id = self.slots.get(&fd)?;
        self.descriptions.get(id).map(|entry| &entry.description)
    }

    pub(super) fn get_mut(&mut self, fd: u64) -> Option<&mut OpenFileDescription> {
        let id = self.slots.get(&fd)?;
        self.descriptions
            .get_mut(id)
            .map(|entry| &mut entry.description)
    }

    pub(super) fn dup(&mut self, fd: u64) -> Result<u64, u32> {
        let id = *self.slots.get(&fd).ok_or(EBADF)?;
        let new_fd = self.free_slot()?;
        let entry = self
            .descriptions
            .get_mut(&id)
            .expect("live slot refers to a description");
        entry.references += 1;
        self.slots.insert(new_fd, id);
        Ok(new_fd)
    }

    pub(super) fn close(&mut self, fd: u64) -> Result<u64, u32> {
        let id = self.slots.remove(&fd).ok_or(EBADF)?;
        let entry = self
            .descriptions
            .get_mut(&id)
            .expect("live slot refers to a description");
        entry.references -= 1;
        if entry.references == 0 {
            self.descriptions.remove(&id);
        }
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file() -> OpenFileDescription {
        OpenFileDescription {
            path: PathBuf::from("same-file"),
            cursor: 0,
            flags: 1,
        }
    }

    #[test]
    fn duplicate_shares_description_but_separate_open_does_not() {
        let mut table = DescriptorTable::default();
        let original = table.insert(file()).unwrap();
        let alias = table.dup(original).unwrap();
        let separate = table.insert(file()).unwrap();
        table.get_mut(alias).unwrap().cursor = 8;
        assert_eq!(table.get(original).unwrap().cursor, 8);
        assert_eq!(table.get(separate).unwrap().cursor, 0);
        assert_eq!(table.get(alias).unwrap().path, PathBuf::from("same-file"));
        assert_eq!(table.get(alias).unwrap().flags, 1);
        assert_eq!(table.close(original), Ok(0));
        assert!(table.get(original).is_none());
        assert_eq!(table.dup(separate), Ok(original));
        assert_eq!(table.get(alias).unwrap().cursor, 8);
        assert_eq!(table.get(original).unwrap().cursor, 0);
        assert_eq!(table.close(alias), Ok(0));
        assert_eq!(table.close(alias), Err(EBADF));
        assert_eq!(table.descriptions.len(), 1);
    }

    #[test]
    fn full_table_does_not_change_references_and_bad_source_is_ebadf() {
        let mut table = DescriptorTable::default();
        let source = table.insert(file()).unwrap();
        for expected in 1..MAX_FDS {
            assert_eq!(table.dup(source), Ok(expected));
        }
        assert_eq!(table.dup(u64::MAX), Err(EBADF));
        assert_eq!(table.dup(source), Err(EMFILE));
        assert_eq!(table.insert(file()), Err(EMFILE));
        for fd in 0..MAX_FDS {
            assert_eq!(table.close(fd), Ok(0));
        }
        assert!(table.descriptions.is_empty());
        assert_eq!(table.insert(file()), Ok(0));
    }
}
