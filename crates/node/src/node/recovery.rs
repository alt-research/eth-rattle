// A block can still be known after pruning removed every state from
// which it can be replayed. Heal just its trie, beside the live disk.
// No partial root is visible to a reader or to a restart.

use disk::Disk;
use evm::{Hash, has_code};
use trie::EMPTY_ROOT;

use super::Node;
use crate::states::add_parts;
use crate::{Missing, Part, Parts};

/// A private append to the current disk. As for a save, always give
/// this back to the node, including on cancellation or a peer failure.
pub struct Recovery {
    disk: Disk,
    block: Hash,
    root: Hash,
}

impl Recovery {
    pub fn block(&self) -> Hash {
        self.block
    }

    pub fn root(&self) -> Hash {
        self.root
    }

    /// Includes complete subtries from earlier batches of this repair.
    pub fn has(&self, batch: &[Missing]) -> Result<Vec<bool>, String> {
        let mut out = Vec::with_capacity(batch.len());
        for item in batch {
            out.push(match item.part {
                Part::Code => has_code(&self.disk, &item.hash)?,
                _ => self.disk.has(&item.hash)?,
            });
        }
        Ok(out)
    }

    /// Flush before taking the node lock for the last time.
    pub fn flush(&mut self) -> Result<String, String> {
        self.disk.flush()?;
        Ok(self.disk.path())
    }

    /// Only the checked, complete output of the healer belongs here.
    pub fn put(&mut self, nodes: &Parts, codes: &Parts) -> Result<(), String> {
        add_parts(&mut self.disk, nodes, codes)
    }
}

impl Node {
    /// Only a selected, previously executed block qualifies. A local
    /// replay in progress takes precedence over a state download.
    pub fn missing_head(&self) -> Option<Hash> {
        let known = self.blocks.recent(&self.head)?;
        if known.has_state
            || !known.was_run()
            || !self.again.is_empty()
            || self.chosen != Some(self.head)
            || self.is_new()
        {
            return None;
        }
        // A new fork choice can require different blocks. Let the
        // downloader fetch those first. A queued child of this head
        // already has a known parent and needs no block download.
        if self.is_behind && self.wanted().is_some() {
            return None;
        }
        Some(self.head)
    }

    pub fn start_recovery(&mut self) -> Result<Option<Recovery>, String> {
        let Some(block) = self.missing_head() else {
            return Ok(None);
        };
        if self.is_saving() || self.copied.is_some() {
            return Ok(None);
        }
        let root = self.head_header().state_root;
        let disk = self.disk()?.start_apart()?;
        self.is_saving = true;
        Ok(Some(Recovery { disk, block, root }))
    }

    /// Serialize the final recheck and publication with fork choice.
    /// The block record must be durable before the disk can name it.
    pub fn end_recovery(&mut self, mut repair: Recovery, complete: bool) -> Result<bool, String> {
        let result = self.publish_recovery(&mut repair, complete);
        self.is_saving = false;
        if result != Ok(true) {
            self.disk()?.end_apart(None);
            return result;
        }
        let hash = repair.block;
        self.disk()?.end_apart(Some(repair.disk));
        let number = self.head_header().number;
        // A reorg can move the saved height backwards. Keep the
        // window ordered and name the recovered block on restart.
        self.saved = number;
        self.saves.retain(|(height, _)| *height < number);
        self.saves.push((number, hash));
        // A disconnected flat history cannot describe this root.
        // Fall back to the verified trie until the next flat rebuild.
        if let Some(flat) = self.runner.state.flat() {
            if !flat.lead(&repair.root) {
                flat.turn_off("recovered a state outside the flat history");
                self.runner.state.set_flat(None);
            }
        }
        if let Some(known) = self.blocks.recent_mut(&hash) {
            known.has_state = true;
        }
        if self.waiting.contains_key(&hash) && !self.ready.contains(&hash) {
            self.ready.push(hash);
        }
        Ok(true)
    }

    fn publish_recovery(&mut self, repair: &mut Recovery, complete: bool) -> Result<bool, String> {
        let Some(selected) = self.missing_head() else {
            return Ok(false);
        };
        let present = repair.root == EMPTY_ROOT || repair.disk.has(&repair.root)?;
        if !crate::pruning::recover(
            &selected,
            &repair.block,
            &self.head_header().state_root,
            &repair.root,
            complete,
            present,
        ) {
            return Ok(false);
        }
        self.store.sync()?;
        repair.disk.commit(&repair.block)?;
        Ok(true)
    }
}
