// States that go to other nodes or come from them, in parts.

use std::collections::BTreeSet;
use std::sync::Arc;

use chain::{Head, Header};
use disk::{Disk, Leftover, Merge, View};
use engine::Payload;
use evm::{
    Copier, EMPTY_CODE_HASH, Filler, Flat, Hash, Prepared, State, has_code, parts_of, storage_of,
    view_has_code, write_code,
};
use rlp::{Reader, RlpError, put_bytes, put_list, put_u64, put_u256};
use trie::{EMPTY_ROOT, Moving, Nodes, with_known_places};

use crate::heal::{Missing, Part};
use crate::node::{KEPT_STATES, Node, SPARE_BYTES, fork_of};
use crate::store::Ran;
use crate::visit::Found;

/// What some accounts need that isn't on the disk.
#[derive(Default)]
pub struct Lacking {
    /// The hashes of codes.
    pub codes: Vec<Hash>,
    /// The hashes of accounts, with the roots of their storages. Each root is here once.
    pub storages: Vec<(Hash, Hash)>,
}

/// The fields of an encoded account, where a root or a code hash can be left out.
fn rewrite(account: &[u8], is_slim: bool) -> Result<Vec<u8>, RlpError> {
    let mut reader = Reader::of_list(account)?;
    let mut fields = Vec::new();
    put_u64(&mut fields, reader.u64()?);
    put_u256(&mut fields, &reader.u256()?);
    for default in [EMPTY_ROOT, EMPTY_CODE_HASH] {
        let bytes = reader.bytes()?;
        let hash: Hash = if bytes.is_empty() {
            default
        } else {
            bytes.try_into().map_err(|_| RlpError::WrongLength)?
        };
        if is_slim && hash == default {
            put_bytes(&mut fields, &[]);
        } else {
            put_bytes(&mut fields, &hash);
        }
    }
    reader.finish()?;
    let mut out = Vec::new();
    put_list(&mut out, &fields);
    Ok(out)
}

/// An account as nodes send it to each other, which leaves out what most don't have.
pub fn slim(account: &[u8]) -> Result<Vec<u8>, RlpError> {
    rewrite(account, true)
}

/// The same account as it is in the trie.
pub fn whole(account: &[u8]) -> Result<Vec<u8>, RlpError> {
    rewrite(account, false)
}

impl Node {
    // For others.

    /// Whether this is the root of the state after one of the last blocks, and it is here.
    pub fn has_root(&self, root: &Hash) -> bool {
        let mut number = self.head_header().number;
        let mut left = KEPT_STATES;
        while let Some(known) = self.at_number(number).and_then(|hash| self.block(&hash)) {
            if !known.has_state {
                return false;
            }
            if known.header.state_root == *root {
                return true;
            }
            if number == 0 || left == 0 {
                return false;
            }
            number -= 1;
            left -= 1;
        }
        false
    }

    /// The nodes of all states that are here.
    pub fn nodes(&mut self) -> &mut Nodes {
        self.runner.state.nodes()
    }

    /// The storage root of the account with this hash, in the state with this root.
    pub fn storage_root(&mut self, root: &Hash, account: &Hash) -> Option<Hash> {
        let account = self.nodes().get(root, account).ok()??;
        Some(parts_of(&account).ok()?.0)
    }

    pub fn find_code(&self, hash: &Hash) -> Option<Vec<u8>> {
        self.runner.state.find_code(hash)
    }

    /// The oldest block that others can get from here with its receipts.
    pub fn oldest(&self) -> u64 {
        std::cmp::min(self.receipts_from, self.head_header().number)
    }

    /// From which block on all are here, besides the first one.
    pub fn blocks_from(&self) -> u64 {
        let first = self.blocks.number(&self.first).unwrap_or(0);
        match self.blocks.next_after(first) {
            Some(number) if number > first + 1 => number,
            _ => first,
        }
    }

    // From others.

    /// Whether this node has run no blocks yet, so that it can start anywhere.
    pub fn is_new(&self) -> bool {
        let is_first = Some(self.saved) == self.blocks.number(&self.first);
        self.head == self.first && is_first
    }

    /// Forgets blocks that were only stored, if the state after the last of them never
    /// came. Returns whether there were any.
    pub fn drop_unrun(&mut self) -> Result<bool, String> {
        if !self.is_new() || !self.blocks.all_recent().any(|(_, known)| !known.was_run()) {
            return Ok(false);
        }
        self.store.clear()?;
        let first = self.first;
        self.blocks.keep_only(&first);
        self.places.clear();
        self.receipts_from = 0;
        if let Some(known) = self.block(&first) {
            let header = known.header.encode(known.fork);
            self.store
                .add(&header, known.fork, &[], Some(&Ran::default()))?;
        }
        // A start doesn't check the block of the state on disk.
        self.store.sync()?;
        Ok(true)
    }

    pub(crate) fn disk(&mut self) -> Result<&mut Disk, String> {
        match self.runner.state.nodes().disk() {
            Some(disk) => Ok(disk),
            None => Err(String::from("there is no disk for the state")),
        }
    }

    /// Whether a node is on the disk, and so all that is below it.
    pub(crate) fn has_node(&mut self, hash: &Hash) -> Result<bool, String> {
        self.disk()?.has(hash)
    }

    /// What is on the disk now, for a thread that looks for many pieces at once.
    pub fn view(&mut self) -> Result<View, String> {
        Ok(self.disk()?.view())
    }

    /// Of those that a view doesn't have, finds the nodes that have come since. This never
    /// reads anything.
    pub fn add_fresh(&mut self, wanted: &[Missing], found: &mut [bool]) -> Result<(), String> {
        let disk = self.disk()?;
        for (one, is_here) in wanted.iter().zip(found) {
            if !*is_here && one.part != Part::Code {
                *is_here = disk.is_fresh(&one.hash);
            }
        }
        Ok(())
    }

    /// What these accounts of a trie need beside themselves.
    pub fn lacking(&mut self, accounts: &[(Vec<u8>, Vec<u8>)]) -> Result<Lacking, String> {
        let disk = self.disk()?;
        let mut codes = BTreeSet::new();
        let mut roots = BTreeSet::new();
        let mut storages = Vec::new();
        for (key, account) in accounts {
            let (root, code) =
                parts_of(account).map_err(|error| format!("an account is damaged: {error:?}"))?;
            if root != EMPTY_ROOT && !roots.contains(&root) && !disk.has(&root)? {
                let mut hash = [0; 32];
                hash.copy_from_slice(key);
                storages.push((hash, root));
                roots.insert(root);
            }
            if code != EMPTY_CODE_HASH && !codes.contains(&code) && !has_code(disk, &code)? {
                codes.insert(code);
            }
        }
        Ok(Lacking {
            codes: codes.into_iter().collect(),
            storages,
        })
    }

    /// Puts nodes and codes on the disk. All that is below the nodes has to be there
    /// already, or among them. If this fails, only what `save_parts` has made safe is
    /// sure to be there.
    pub fn add_parts(
        &mut self,
        nodes: &[(Hash, Vec<u8>)],
        codes: &[(Hash, Vec<u8>)],
    ) -> Result<(), String> {
        if !self.is_new() {
            return Err(String::from("blocks have been run meanwhile"));
        }
        let disk = self.disk()?;
        let result = add_parts(disk, nodes, codes);
        if result.is_err() {
            disk.forget();
        }
        result
    }

    /// Stores a block that isn't going to be run, since the state after a later one comes
    /// from other nodes.
    pub fn add_unrun(&mut self, header: &Header, payload: &Payload) -> Result<(), String> {
        if self.blocks.contains(&payload.hash) {
            return Ok(());
        }
        let fork = fork_of(&self.config, header)?;
        let (place, starts) = self
            .store
            .add(&header.encode(fork), fork, &payload.block, None)?;
        self.places.add(header.number, &starts);
        self.add_known(header.clone(), fork, Some(place), false);
        Ok(())
    }

    /// Makes the parts safe from a crash that have come so far, together with a note of
    /// whoever gets them.
    pub fn save_parts(&mut self, progress: &[u8]) -> Result<(), String> {
        if !self.is_new() {
            return Err(String::from("blocks have been run meanwhile"));
        }
        // It is still the first state that a restart can go on from.
        let mut label = self.first.to_vec();
        label.extend_from_slice(progress);
        let disk = self.disk()?;
        disk.need_all();
        disk.commit(&label)?;
        self.progress = progress.to_vec();
        Ok(())
    }

    /// The note with which parts of a state were last made safe.
    pub fn progress(&self) -> &[u8] {
        &self.progress
    }

    // Tables of what is on the disk.

    /// Starts to make a new table of all that is on the disk, if it is time. This goes on
    /// without the node, and the result has to go to `end_merge`.
    pub fn start_merge(&mut self) -> Option<Merge> {
        match self.disk() {
            Ok(disk) => disk.start_merge(),
            Err(_) => None,
        }
    }

    /// What comes back should be dropped by somebody who doesn't hold the node.
    pub fn end_merge(
        &mut self,
        merge: Merge,
        result: Result<(), String>,
    ) -> Result<Leftover, String> {
        self.disk()?.end_merge(merge, result)
    }

    // Parts of a state, all of which have to come before it counts.

    /// How many parts aren't safe yet.
    pub fn waiting_parts(&mut self) -> usize {
        match self.disk() {
            Ok(disk) => disk.waiting(),
            Err(_) => 0,
        }
    }

    /// Prepares `save_parts` or `start_from`, and returns a file whose content should reach
    /// the disk before. That can take long, and others can use the node meanwhile.
    pub fn end_parts(&mut self) -> Result<String, String> {
        let disk = self.disk()?;
        disk.flush()?;
        Ok(disk.path())
    }

    /// Goes on from a block whose state has come from other nodes.
    pub fn start_from(&mut self, hash: &Hash) -> Result<(), String> {
        let header = match self.block(hash) {
            Some(known) => Header::clone(&known.header),
            None => return Err(String::from("the block for the state isn't known")),
        };
        if !self.is_new() || !self.has_node(&header.state_root)? {
            return Err(String::from("the state isn't complete"));
        }
        // After this the state on disk is for that block, so it has to stay too.
        self.store.sync()?;
        let disk = self.disk()?;
        disk.need_all();
        disk.commit(hash)?;
        let disk = match self.nodes().take_disk() {
            Some(disk) => disk,
            None => return Err(String::from("there is no disk for the state")),
        };
        let state = State::at_root(header.state_root, Nodes::on(disk), Vec::new());
        for known in self.blocks.all_recent_mut() {
            known.has_state = known.header.hash == *hash;
        }
        self.progress.clear();
        self.saved = header.number;
        self.saves = vec![(header.number, *hash)];
        self.kept_nodes = 0;
        self.receipts_from = header.number + 1;
        if let Some(old) = self.runner.state.flat() {
            old.turn_off("another state has taken its place");
        }
        self.runner = Head {
            hashes: self.hashes(&header),
            past: self.past(&header)?,
            header,
            state,
            crew: Arc::clone(&self.runner.crew),
            seen: Arc::clone(&self.runner.seen),
            next: chain::Next::default(),
        };
        self.set_head(*hash);
        self.open_flat();
        Ok(())
    }

    // The flat state.

    /// Uses the flat state in a folder from now on, or begins to make one there. Then
    /// `take_filler` has something to do for somebody. No block may have been run yet since
    /// `open`.
    pub fn use_flat(&mut self, place: FlatPlace) {
        self.flat_place = Some(place);
        self.open_flat();
    }

    /// If a flat state is off, says why. That can have happened at any time since it was opened,
    /// also while the node ran the blocks after the last save.
    pub(crate) fn look_at_flat(&mut self) {
        let Some(reason) = self.last_flat.as_ref().and_then(|flat| flat.reason()) else {
            return;
        };
        let problem = format!("doesn't use the flat state any more: {reason}");
        self.problems.push(problem);
        self.last_flat = None;
    }

    /// If this fails, the node goes on without it.
    fn open_flat(&mut self) {
        self.look_at_flat();
        let Some(FlatPlace {
            folder,
            secret,
            least,
        }) = &self.flat_place
        else {
            return;
        };
        if self.runner.state.disk_bytes() < *least {
            self.filler = None;
            return;
        }
        // This is the state on disk, and all others come after it.
        let root = self.runner.header.state_root;
        self.filler = None;
        let flat = match Flat::open(folder, &root) {
            Ok(Some(flat)) => Arc::new(flat),
            found => {
                self.problems.extend(found.err());
                match Filler::new(folder, &root, *secret) {
                    Ok(filler) => {
                        let flat = Arc::clone(filler.flat());
                        self.filler = Some(filler);
                        flat
                    }
                    Err(problem) => {
                        self.problems.push(problem);
                        return;
                    }
                }
            }
        };
        self.last_flat = Some(Arc::clone(&flat));
        self.runner.state.set_flat(Some(flat));
    }

    /// Writes to the flat state what has changed, if that is much. Without other threads,
    /// nobody else does it.
    pub(crate) fn write_flat(&mut self) {
        if let Some(flat) = self.flat().filter(|flat| flat.has_much()) {
            self.problems.extend(flat.apply().err());
        }
    }

    /// The flat state, if there is one.
    pub fn flat(&self) -> Option<Arc<Flat>> {
        self.runner.state.flat()
    }

    /// If a flat state has to be made, what each of several threads gives to `Filler::work`.
    /// After that comes `Filler::finish`.
    pub fn take_filler(&mut self, threads: usize) -> Option<(Filler, Vec<View>)> {
        let filler = self.filler.take()?;
        Some((filler, self.runner.state.views(threads)))
    }
}

/// Where a flat state is, and when there is one.
pub struct FlatPlace {
    pub folder: String,
    /// It has to be random, and is only for a new one.
    pub secret: [u8; 16],
    /// There is one only if the tries take at least so many bytes on the disk.
    pub least: u64,
}

/// What comes next when somebody copies states.
pub enum Round {
    /// Each of these is for a thread that does `Copier::work`. After that comes
    /// `Copier::end_round`.
    Copy(Vec<View>),
    /// All is there. After preparing the move, call `Node::finish_copy`
    /// with this name to publish and install the copy together.
    Finish(Hash),
}

impl Node {
    // New files without old states.

    /// Asks for a copy of the states that are still needed. Returns false if somebody makes
    /// one already.
    pub fn want_copy(&mut self) -> bool {
        self.wants_copy = self.copied.is_none();
        self.wants_copy
    }

    /// Starts to copy the states that are still needed to new files, if most of what is in
    /// the old ones isn't, or if somebody wants it.
    pub fn start_copy(&mut self) -> Result<Option<Copier>, String> {
        let is_time = self.wants_copy || self.runner.state.is_large(SPARE_BYTES);
        if !is_time || self.copied.is_some() || self.is_new() || self.check_saves().is_err() {
            return Ok(None);
        }
        self.wants_copy = false;
        let copier = self.runner.state.start_copy()?;
        self.copied = Some(Vec::new());
        Ok(Some(copier))
    }

    /// Take a fresh snapshot even at handoff. An equally high block
    /// of another fork cannot serve as a starting point.
    fn saved_chain(&self) -> Vec<(u64, bool)> {
        let mut saves = Vec::with_capacity(self.saves.len());
        for &(height, hash) in &self.saves {
            saves.push((height, self.at_number(height) == Some(hash)));
        }
        saves
    }

    fn check_saves(&self) -> Result<(), String> {
        match crate::pruning::covered(&self.saved_chain(), self.head_header().number) {
            true => Ok(()),
            false => Err(String::from("no saved state comes before the head")),
        }
    }

    /// Gives up, or notes that the copy is in use.
    pub fn end_copy(&mut self) {
        self.copied = None;
        self.is_going_over = false;
    }

    /// What somebody who copies has to do next, with so many threads.
    pub fn next_round(&mut self, copier: &Copier, threads: usize) -> Result<Round, String> {
        let Some((_, newest)) = self.saves.last().copied() else {
            return Err(String::from("no state is on disk"));
        };
        let Some(mut copied) = self.copied.take() else {
            return Err(String::from("no copy in progress"));
        };
        // The first pass can take long enough to age out older saves.
        // Recompute membership by full block hash on each new window.
        let seen: Vec<bool> = self.saves.iter().map(|(_, h)| copied.contains(h)).collect();
        let start = crate::pruning::resume(&seen, copied.is_empty());
        if start < self.saves.len() {
            for (index, (_, hash)) in self.saves.iter().enumerate().skip(start) {
                if !seen[index] {
                    // A gap is not evidence of convergence. In particular
                    // never label the new disk with a root we skipped.
                    let Some(known) = self.block(hash) else {
                        return Err(String::from("missing block for a saved state"));
                    };
                    copier.add(&known.header.state_root);
                    copied.push(*hash);
                }
            }
            self.copied = Some(copied);
            return Ok(Round::Copy(self.runner.state.views(threads)));
        }
        self.copied = Some(copied);
        self.check_saves()?;
        // Until `use_copy`, nothing else may write to the disk.
        self.is_going_over = true;
        Ok(Round::Finish(newest))
    }

    /// The nodes of states in memory, for `Copier::prepare`.
    pub fn start_moving(&mut self) -> Moving {
        self.settle();
        self.runner.state.nodes().start_moving()
    }

    /// Prepare without the node, but check the fork again before the
    /// disk head changes. Keep exclusive access through installation:
    /// a reorg cannot slip between admission and publication. The caller
    /// still ends the copy on either result and removes unused files.
    pub fn finish_copy(
        &mut self,
        copier: &Copier,
        label: &Hash,
        prepared: &mut Prepared,
    ) -> Result<Disk, String> {
        self.settle();
        let Some(copied) = &self.copied else {
            return Err(String::from("no copy in progress"));
        };
        let seen: Vec<bool> = self.saves.iter().map(|(_, h)| copied.contains(h)).collect();
        let latest = self.saves.last().is_some_and(|(_, hash)| hash == label);
        if !crate::pruning::publish(
            self.is_going_over,
            latest,
            &seen,
            &self.saved_chain(),
            self.head_header().number,
        ) {
            return Err(String::from("copy no longer covers the saved chain"));
        }
        copier.finish(label)?;
        self.install_copy(copier, prepared)
    }

    /// Goes over to a copy after its last round and its `finish`. Returns the old files, for
    /// somebody to remove.
    pub fn use_copy(&mut self, copier: &Copier) -> Result<Disk, String> {
        let mut prepared = copier.prepare(self.start_moving())?;
        self.use_copy_apart(copier, &mut prepared)
    }

    /// The same after somebody has given `start_moving` to `Copier::prepare`, without the node.
    pub fn use_copy_apart(
        &mut self,
        copier: &Copier,
        prepared: &mut Prepared,
    ) -> Result<Disk, String> {
        self.settle();
        self.check_saves()?;
        self.install_copy(copier, prepared)
    }

    fn install_copy(&mut self, copier: &Copier, prepared: &mut Prepared) -> Result<Disk, String> {
        // What runs just now has read the old files.
        self.forget_rehearsal();
        let old = self.runner.state.use_copy_apart(copier, prepared)?;
        self.is_going_over = false;
        // Questions have read these codes in the old files, and the copy may lack some. Those
        // under way still add to the old list.
        self.codes = Found::default();
        // Others need some of what is gone. The saved states can be on more than one branch.
        let mut gone = Vec::new();
        for (hash, known) in self.blocks.all_recent() {
            let mut saves = self.saves.iter();
            if known.has_state && !saves.any(|(_, save)| self.is_before(save, hash)) {
                gone.push(*hash);
            }
        }
        for hash in &gone {
            if let Some(known) = self.blocks.recent_mut(hash) {
                known.has_state = false;
            }
        }
        Ok(old)
    }
}

/// Which of these a view has. Many threads can look at the same time.
pub fn has_all(view: &View, wanted: &[Missing]) -> Result<Vec<bool>, String> {
    let mut out = Vec::with_capacity(wanted.len());
    for one in wanted {
        out.push(match one.part {
            Part::Code => view_has_code(view, &one.hash)?,
            _ => view.find(&one.hash)?.is_some(),
        });
    }
    Ok(out)
}

pub(crate) fn add_parts(
    disk: &mut Disk,
    nodes: &[(Hash, Vec<u8>)],
    codes: &[(Hash, Vec<u8>)],
) -> Result<(), String> {
    for (hash, bytes) in codes {
        write_code(disk, hash, bytes)?;
    }
    // Hardly any come twice, so it isn't worth it to look for older ones.
    for (hash, raw) in nodes {
        if !disk.is_fresh(hash) {
            // Those below it have come before, and mostly not long ago.
            let raw = with_known_places(raw, disk, storage_of)
                .map_err(|error| format!("a node is damaged: {error:?}"))?;
            disk.add(hash, &raw)?;
        }
    }
    Ok(())
}
