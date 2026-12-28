// The file with the values of one state. It has many pages of the same size, and the first
// half of a key says which one a value is on, so that it takes one read to find it, or to
// find that there is none. If a page is full, what doesn't fit goes on to the next one, and
// the full one notes that.
//
// Values change in place. A crash can leave some of the changes done and others not. That is
// no harm as long as somebody has all of them and makes them again, in the same order or a
// later one: until then, whoever looks for one of these keys must not ask here. For this, a
// page always notes that something has gone on before that something is on the next page.
//
// The number of pages stays the same. If the values need more, they go to a new file.
//
// The filter beside the file says of most keys that aren't there that they aren't. It gets a
// new key before the page does.

use std::fs::{File, OpenOptions, remove_file};
use std::io::{Error, ErrorKind};
use std::os::unix::fs::FileExt;
use std::sync::Arc;

use crate::filter::{self, BLOCK_SIZE, Filter};
use crate::key::{Key, Secret};
use crate::page::{self, Look, PAGE_SIZE, PREFIX, ROOM};

/// Pages after those that keys name, for what doesn't fit on the last ones.
pub(crate) const SPARE: u64 = 16;
/// How full a new file is, in parts of 16.
const FULL: u64 = 12;
/// How full a file may get. With more, many values wouldn't be on their own pages, and at last
/// they would go on from page to page until the end.
const MOST_FULL: u64 = 14;
/// How many pages to look at to know how full a file is.
const LOOKED_AT: u64 = 1024;
/// After how many changed pages to wait for the disk. Otherwise gigabytes of them would go there
/// at once, and nobody could read anything meanwhile.
const CHANGED_AT_ONCE: usize = 1024;
/// How many pages are read or written at once by somebody who goes through all.
const AT_ONCE: usize = 256;

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Found {
    Value(Vec<u8>),
    /// There is no such account, or the slot has zero.
    Absent,
    /// A page is damaged or couldn't be read.
    Unknown,
}

/// A key and what it holds now, or nothing if it has gone.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Change {
    pub key: Key,
    pub value: Option<Vec<u8>>,
}

/// What has to be done on some page, in this order.
#[derive(Clone, Debug)]
pub(crate) struct Later {
    pub(crate) page: u64,
    pub(crate) changes: Vec<Change>,
}

/// What has been written since the last wait for the disk, and nothing for each wait.
#[cfg(test)]
type Journal = Vec<Option<(u64, Vec<u8>)>>;

/// Copies share the file.
#[derive(Clone, Debug)]
pub(crate) struct Base {
    file: Arc<File>,
    filter: Arc<Filter>,
    pub(crate) pages: u64,
    secret: Secret,
    /// All pages that were written, and nothing for each `sync`.
    #[cfg(test)]
    journal: Arc<std::sync::Mutex<Journal>>,
}

/// How many pages values with so many bytes in all need, with the keys.
pub(crate) fn pages_for(bytes: u64) -> u64 {
    bytes / (ROOM as u64 * FULL / 16) + 1
}

/// How many bytes a value takes on its page.
pub(crate) fn room_for(value: &[u8]) -> u64 {
    (PREFIX + value.len()) as u64
}

/// The name of the filter of the file with this one.
pub(crate) fn filter_path(path: &str) -> String {
    format!("{path}.filter")
}

/// Removes both files, if they are there.
pub(crate) fn remove(path: &str) -> Result<(), Error> {
    for path in [path, &filter_path(path)] {
        match remove_file(path) {
            Err(error) if error.kind() != ErrorKind::NotFound => return Err(error),
            _ => {}
        }
    }
    Ok(())
}

impl Base {
    /// A new file. Until `fill` has written every page, they all count as damaged.
    pub(crate) fn new(path: &str, pages: u64, secret: Secret) -> Result<Base, Error> {
        let file = File::create(path)?;
        file.set_len((pages + SPARE) * PAGE_SIZE as u64)?;
        Filter::new(&filter_path(path), pages, secret)?;
        Base::open(path, pages, secret)
    }

    pub(crate) fn open(path: &str, pages: u64, secret: Secret) -> Result<Base, Error> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        Self::from_file(path, file, pages, secret, false)
    }

    pub(crate) fn inspect(path: &str, pages: u64, secret: Secret) -> Result<Base, Error> {
        Self::from_file(path, File::open(path)?, pages, secret, true)
    }

    fn from_file(
        path: &str,
        file: File,
        pages: u64,
        secret: Secret,
        read_only: bool,
    ) -> Result<Base, Error> {
        if pages == 0
            || pages > u64::MAX / PAGE_SIZE as u64 - SPARE
            || file.metadata()?.len() != (pages + SPARE) * PAGE_SIZE as u64
        {
            return Err(Error::from(ErrorKind::InvalidData));
        }
        Ok(Base {
            file: Arc::new(file),
            filter: Arc::new(Filter::open(&filter_path(path), pages, secret, read_only)?),
            pages,
            secret,
            #[cfg(test)]
            journal: Arc::default(),
        })
    }

    pub(crate) fn secret(&self) -> Secret {
        self.secret
    }

    /// Waits until all pages that were written are on the disk.
    fn sync_pages(&self) -> Result<(), Error> {
        #[cfg(test)]
        self.journal.lock().unwrap().push(None);
        self.file.sync_data()
    }

    /// Waits until all changes are on the disk, those of the filter too.
    pub(crate) fn sync(&self) -> Result<(), Error> {
        self.filter.sync()?;
        self.sync_pages()
    }

    /// Reads the whole filter, so that the system has it in memory.
    pub(crate) fn warm(&self) {
        self.filter.warm();
    }

    /// Where to look for a key first. Larger keys never come before smaller ones.
    pub(crate) fn page_of(&self, high: u64) -> u64 {
        ((high as u128 * self.pages as u128) >> 64) as u64
    }

    fn read(&self, at: u64, bytes: &mut [u8]) -> Result<bool, Error> {
        self.file.read_exact_at(bytes, at * PAGE_SIZE as u64)?;
        Ok(page::is_whole(bytes, &self.secret, at))
    }

    fn write(&self, at: u64, bytes: &mut [u8]) -> Result<(), Error> {
        page::seal(bytes, &self.secret, at);
        #[cfg(test)]
        self.journal
            .lock()
            .unwrap()
            .push(Some((at, bytes.to_vec())));
        self.file.write_all_at(bytes, at * PAGE_SIZE as u64)
    }

    pub(crate) fn get(&self, key: &Key) -> Found {
        let mut at = self.page_of(key.high);
        if !self.filter.may_have(at, key) {
            return Found::Absent;
        }
        let mut bytes = [0; PAGE_SIZE];
        while at < self.pages + SPARE {
            if !matches!(self.read(at, &mut bytes), Ok(true)) {
                return Found::Unknown;
            }
            match page::look(&bytes, key) {
                Look::At(start, end) => return Found::Value(bytes[start..end].to_vec()),
                Look::Absent(false) => return Found::Absent,
                Look::Absent(true) => at += 1,
                Look::Damaged => return Found::Unknown,
            }
        }
        Found::Unknown
    }

    /// Count distinct live base entries not superseded by the selected
    /// logs. A partially applied change may leave a later copy of a key in
    /// the same overflow run. Like get and range, count only the first.
    pub(crate) fn inspect_entries(
        &self,
        changes: &std::collections::HashMap<Key, Option<Vec<u8>>>,
    ) -> Result<u64, String> {
        let mut page = [0; PAGE_SIZE];
        let mut seen = std::collections::HashSet::new();
        let mut first = 0;
        let mut count = 0;
        for at in 0..self.pages + SPARE {
            if at < self.pages {
                self.filter
                    .check_block(at)
                    .map_err(|e| format!("filter page {at}: {e}"))?;
            }
            if !self
                .read(at, &mut page)
                .map_err(|e| format!("page {at}: {e}"))?
            {
                return Err(format!("page {at}: damaged checksum or length"));
            }
            let mut bad = false;
            let whole = page::each(&page, |key, value| {
                let home = self.page_of(key.high);
                if home < first || home > at || value.len() > page::MOST_VALUE {
                    bad = true;
                } else if !changes.contains_key(&key) && seen.insert(key) {
                    count += 1;
                }
            });
            if !whole || bad {
                return Err(format!("page {at}: invalid entry or overflow"));
            }
            if !page::goes_on(&page) {
                seen.clear();
                first = at + 1;
            }
        }
        Ok(count)
    }

    /// How many bytes all values take, and `more`.
    ///
    /// The keys are spread evenly, so some of the pages say how full all are.
    pub(crate) fn needs(&self, more: u64) -> Result<u64, Error> {
        let count = std::cmp::min(self.pages, LOOKED_AT);
        let mut bytes = [0; PAGE_SIZE];
        let (mut taken, mut whole) = (0, 0);
        for i in 0..count {
            let at = (i as u128 * self.pages as u128 / count as u128) as u64;
            if self.read(at, &mut bytes)? {
                taken += page::taken(&bytes);
                whole += 1;
            }
        }
        if whole == 0 {
            return Err(Error::from(ErrorKind::InvalidData));
        }
        Ok((taken as u128 * self.pages as u128 / whole as u128) as u64 + more)
    }

    /// Whether so many bytes would be too much for these pages.
    pub(crate) fn is_too_small(&self, needed: u64) -> bool {
        needed > self.pages * (ROOM as u64 * MOST_FULL / 16)
    }

    /// All values with keys from `first` to `last`, by the first half, and sorted. If a key is
    /// there twice, then the first one counts, as for `get`.
    pub(crate) fn range(&self, first: u64, last: u64) -> Result<Vec<Change>, Error> {
        let (mut at, end) = (self.page_of(first), self.page_of(last));
        let most = std::cmp::min(end - at + 1, AT_ONCE as u64) as usize;
        let mut all = vec![0; most * PAGE_SIZE];
        let mut values = Vec::new();
        let mut goes_on = false;
        while at <= end || goes_on {
            let left = std::cmp::max(end + 1, at + 1) - at;
            let count = std::cmp::min(left, AT_ONCE as u64) as usize;
            if at + count as u64 > self.pages + SPARE {
                break;
            }
            let bytes = &mut all[..count * PAGE_SIZE];
            self.file.read_exact_at(bytes, at * PAGE_SIZE as u64)?;
            for i in 0..count {
                let bytes = &bytes[i * PAGE_SIZE..(i + 1) * PAGE_SIZE];
                let is_right = page::is_whole(bytes, &self.secret, at + i as u64)
                    && page::each(bytes, |key, value| {
                        if first <= key.high && key.high <= last {
                            values.push(Change {
                                key,
                                value: Some(value.to_vec()),
                            });
                        }
                    });
                // Nobody knows what it had, so a new file would lack it.
                if !is_right {
                    return Err(Error::from(ErrorKind::InvalidData));
                }
                goes_on = page::goes_on(bytes);
            }
            at += count as u64;
        }
        values.sort_by_key(|value| value.key);
        values.dedup_by_key(|value| value.key);
        Ok(values)
    }

    /// Gives back the room on the disk, though somebody may still have the file open. They
    /// can't read anything from it any more.
    pub(crate) fn cut(&self) {
        let _ = self.file.set_len(0);
        self.filter.cut();
    }

    /// Makes one change on a page, and says what is left to do on the next one.
    ///
    /// If something has gone on from here, then an older value of the key can be there, from
    /// before a crash too, so it has to be looked for even if there was one here.
    fn put(bytes: &mut [u8], change: Change) -> Option<Change> {
        if let Look::At(start, end) = page::look(bytes, &change.key) {
            page::remove(bytes, start, end);
        }
        let fits = match &change.value {
            Some(value) => page::add(bytes, &change.key, value),
            None => true,
        };
        if !fits {
            page::go_on(bytes);
            return Some(change);
        }
        if !page::goes_on(bytes) {
            return None;
        }
        Some(Change {
            key: change.key,
            value: None,
        })
    }

    /// Makes changes, which have to be sorted by their keys, with one for each key at most.
    /// All of them are for pages before `end`. If something has to go on from there, it is
    /// returned. `first` is done before them.
    ///
    /// Says too how many pages were damaged. They stay so.
    pub(crate) fn change(
        &self,
        first: Option<Later>,
        changes: &[Change],
        end: u64,
    ) -> Result<(Option<Later>, usize), Error> {
        let mut bytes = vec![0; PAGE_SIZE];
        let (mut damaged, mut written) = (0, 0);
        let (mut at, mut carried) = match first {
            Some(first) => (first.page, first.changes),
            None => (0, Vec::new()),
        };
        let mut i = 0;
        while i < changes.len() || !carried.is_empty() {
            if carried.is_empty() {
                at = self.page_of(changes[i].key.high);
            }
            if at >= end {
                let later = Later {
                    page: at,
                    changes: carried,
                };
                return Ok((Some(later), damaged));
            }
            let is_whole = self.read(at, &mut bytes)?;
            let went_on = is_whole && page::goes_on(&bytes);
            let mut next = Vec::new();
            let mut old = Vec::new();
            if is_whole && !went_on {
                old.extend_from_slice(&bytes);
            }
            let own = |one: &&Change| self.page_of(one.key.high) == at;
            let stop = i + changes[i..].iter().take_while(own).count();
            // What has come from an earlier page is in the filter already, at that page.
            let added = carried.iter().chain(&changes[i..stop]).filter(own);
            let added = added.filter(|one| one.value.is_some());
            self.filter.add(at, added.map(|one| &one.key))?;
            for change in carried {
                if is_whole {
                    next.extend(Base::put(&mut bytes, change));
                }
            }
            for change in &changes[i..stop] {
                if is_whole {
                    next.extend(Base::put(&mut bytes, change.clone()));
                }
            }
            i = stop;
            if is_whole {
                if page::goes_on(&bytes) && !went_on {
                    page::go_on(&mut old);
                    self.write(at, &mut old)?;
                    self.sync_pages()?;
                }
                self.write(at, &mut bytes)?;
                written += 1;
                if written % CHANGED_AT_ONCE == 0 {
                    self.sync_pages()?;
                }
            } else {
                damaged += 1;
            }
            carried = next;
            at += 1;
        }
        Ok((None, damaged))
    }

    /// Writes the pages from `first` on and before `end`, or before the very end if there is
    /// none. `values` are sorted. Those that belong to other pages or don't fit are returned.
    pub(crate) fn fill(
        &self,
        first: u64,
        end: Option<u64>,
        values: Vec<Change>,
    ) -> Result<Vec<Later>, Error> {
        let end = end.unwrap_or(self.pages + SPARE);
        let mut left: Vec<Later> = Vec::new();
        let most = std::cmp::min(AT_ONCE as u64, end.saturating_sub(first)) as usize;
        let mut all = vec![0; most * PAGE_SIZE];
        let mut blocks = vec![0; most * BLOCK_SIZE];
        let mut values = values.into_iter().peekable();
        let mut start = first;
        while start < end {
            let count = std::cmp::min(AT_ONCE as u64, end - start) as usize;
            for i in 0..count {
                let at = start + i as u64;
                let bytes = &mut all[i * PAGE_SIZE..(i + 1) * PAGE_SIZE];
                page::clear(bytes);
                let block = &mut blocks[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE];
                block.fill(0);
                let mut next = Vec::new();
                while let Some(change) = values.next_if(|one| self.page_of(one.key.high) == at) {
                    filter::set(block, &change.key);
                    if let Some(change) = Base::put(bytes, change) {
                        // Nothing older is on the next page, so there is nothing to take away.
                        if change.value.is_some() {
                            next.push(change);
                        }
                    }
                }
                if !next.is_empty() {
                    left.push(Later {
                        page: at + 1,
                        changes: next,
                    });
                }
                page::seal(bytes, &self.secret, at);
                filter::seal(block, &self.secret, at);
            }
            // No key has its place on the spare pages.
            let named = self.pages.saturating_sub(start).min(count as u64) as usize;
            self.filter.write(start, &blocks[..named * BLOCK_SIZE])?;
            self.file
                .write_all_at(&all[..count * PAGE_SIZE], start * PAGE_SIZE as u64)?;
            start += count as u64;
        }
        for change in values {
            let page = self.page_of(change.key.high);
            match left.last_mut() {
                Some(last) if last.page == page => last.changes.push(change),
                _ => left.push(Later {
                    page,
                    changes: vec![change],
                }),
            }
        }
        Ok(left)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    struct Dice(u64);

    impl Dice {
        fn below(&mut self, limit: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 11) % limit
        }
    }

    const SECRET: Secret = Secret {
        first: 5,
        second: 6,
    };

    fn key(i: u64) -> Key {
        Key::of(&SECRET, &[&i.to_le_bytes()])
    }

    fn some_value(dice: &mut Dice) -> Vec<u8> {
        let size = if dice.below(4) == 0 { 254 } else { 40 };
        vec![dice.below(256) as u8; dice.below(size + 1) as usize]
    }

    /// How many keys there are. The fewer, the more often each of them changes.
    const KEYS: u64 = 250;

    fn some_changes(dice: &mut Dice, model: &mut BTreeMap<u64, Vec<u8>>) -> Vec<Change> {
        let mut numbers: Vec<u64> = (0..1 + dice.below(60)).map(|_| dice.below(KEYS)).collect();
        numbers.sort_unstable();
        numbers.dedup();
        let mut changes = Vec::new();
        for i in numbers {
            // Fewer values than numbers, so that pages get emptier too.
            let value = if dice.below(5) < 3 {
                let value = some_value(dice);
                model.insert(i, value.clone());
                Some(value)
            } else {
                model.remove(&i);
                None
            };
            changes.push(Change { key: key(i), value });
        }
        changes.sort_unstable_by_key(|change| change.key);
        changes
    }

    fn make_all(base: &Base, changes: &[Change]) {
        let (left, damaged) = base.change(None, changes, base.pages + SPARE).unwrap();
        assert!(left.is_none() && damaged == 0);
    }

    fn check(base: &Base, model: &BTreeMap<u64, Vec<u8>>) {
        for i in 0..KEYS {
            let wanted = match model.get(&i) {
                Some(value) => Found::Value(value.clone()),
                None => Found::Absent,
            };
            assert_eq!(base.get(&key(i)), wanted, "{i}");
        }
    }

    /// Whoever finds a value on a page after its own has to be led there by all pages before
    /// it. Unless there was a crash just now, no key is there twice.
    fn check_pages(base: &Base, was_crash: bool) {
        let mut keys = Vec::new();
        let mut led = Vec::new();
        for at in 0..base.pages + SPARE {
            let mut bytes = vec![0; PAGE_SIZE];
            assert!(base.read(at, &mut bytes).unwrap());
            for i in 0..KEYS {
                if let Look::At(_, _) = page::look(&bytes, &key(i)) {
                    let home = base.page_of(key(i).high);
                    assert!(led[home as usize..].iter().all(|led| *led), "{home} {at}");
                    keys.push(i);
                }
            }
            led.push(page::goes_on(&bytes));
        }
        let count = keys.len();
        keys.sort_unstable();
        keys.dedup();
        assert!(was_crash || keys.len() == count);
    }

    fn path(name: &str) -> String {
        let folder = std::env::temp_dir();
        let number = std::process::id();
        format!("{}/flat-{name}-{number}", folder.display())
    }

    /// An empty file with so few pages that most of them are full.
    fn small(name: &str, pages: u64) -> Base {
        let base = Base::new(&path(name), pages, SECRET).unwrap();
        assert!(base.fill(0, None, Vec::new()).unwrap().is_empty());
        base
    }

    #[test]
    fn holds_what_was_put_in() {
        for seed in 1..40 {
            let mut dice = Dice(seed * 77_777);
            let base = small("holds", 2 + seed % 12);
            let mut model = BTreeMap::new();
            for _ in 0..60 {
                let changes = some_changes(&mut dice, &mut model);
                make_all(&base, &changes);
            }
            check(&base, &model);
        }
        remove(&path("holds")).unwrap();
    }

    /// A crash leaves all that came before some sync, and any part of what came after it.
    /// Then all changes since the last whole state are made again, maybe with later ones.
    #[test]
    fn a_crash_does_no_harm() {
        for seed in 1..1_500 {
            let mut dice = Dice(seed * 99_991);
            // Most of the pages get full for the first time while this runs.
            let base = small("crash", 2 + seed % 4);
            let mut model = BTreeMap::new();
            for _ in 0..1 + dice.below(5) {
                let changes = some_changes(&mut dice, &mut model);
                make_all(&base, &changes);
            }
            for _ in 0..4 {
                let mut before = Vec::new();
                std::io::Read::read_to_end(&mut File::open(path("crash")).unwrap(), &mut before)
                    .unwrap();
                let filter = filter_path(&path("crash"));
                let bits = std::fs::read(&filter).unwrap();
                base.journal.lock().unwrap().clear();
                let changes = some_changes(&mut dice, &mut model);
                make_all(&base, &changes);
                let journal = std::mem::take(&mut *base.journal.lock().unwrap());
                let stop = dice.below(journal.len() as u64 + 1) as usize;
                let synced = journal[..stop]
                    .iter()
                    .rposition(Option::is_none)
                    .unwrap_or(0);
                base.file.write_all_at(&before, 0).unwrap();
                // Nobody has waited for the filter yet.
                if dice.below(2) == 0 {
                    base.filter.write(0, &bits).unwrap();
                }
                for (i, write) in journal[..stop].iter().enumerate() {
                    if let Some((at, bytes)) = write {
                        if i < synced || dice.below(2) == 0 {
                            base.file
                                .write_all_at(bytes, at * PAGE_SIZE as u64)
                                .unwrap();
                        }
                    }
                }
                check_pages(&base, true);
                // Whatever hasn't changed is still right.
                for i in 0..KEYS {
                    if changes.iter().all(|change| change.key != key(i)) {
                        let wanted = match model.get(&i) {
                            Some(value) => Found::Value(value.clone()),
                            None => Found::Absent,
                        };
                        assert_eq!(base.get(&key(i)), wanted);
                    }
                }
                let mut all: BTreeMap<Key, Change> = BTreeMap::new();
                for change in changes {
                    all.insert(change.key, change);
                }
                for _ in 0..dice.below(3) {
                    for change in some_changes(&mut dice, &mut model) {
                        all.insert(change.key, change);
                    }
                }
                let again: Vec<Change> = all.into_values().collect();
                make_all(&base, &again);
                check(&base, &model);
                check_pages(&base, false);
            }
        }
        remove(&path("crash")).unwrap();
    }

    /// Nothing on a page that was only partly written counts, and the others are fine.
    #[test]
    fn a_torn_page_says_nothing() {
        let mut dice = Dice(4_242);
        let base = small("torn", 10);
        let mut model = BTreeMap::new();
        for _ in 0..30 {
            let changes = some_changes(&mut dice, &mut model);
            make_all(&base, &changes);
        }
        let mut bytes = [0; 1];
        base.file
            .read_exact_at(&mut bytes, 7 * 4096 + 3000)
            .unwrap();
        bytes[0] ^= 1;
        base.file.write_all_at(&bytes, 7 * 4096 + 3000).unwrap();
        let mut unknown = 0;
        for i in 0..KEYS {
            match base.get(&key(i)) {
                Found::Unknown => unknown += 1,
                Found::Absent => assert!(!model.contains_key(&i)),
                Found::Value(value) => assert_eq!(Some(&value), model.get(&i)),
            }
        }
        assert!(unknown > 5 && unknown < 100, "{unknown}");
        remove(&path("torn")).unwrap();
    }
}
