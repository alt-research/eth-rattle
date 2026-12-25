// Runs tests with a flat state, made from the state that a test begins with.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use evm::{Flat, State};
use node::{FlatPlace, Node};

/// Zero without a flat state, one to use it, and two to compare all that it says.
static WAY: AtomicUsize = AtomicUsize::new(0);
/// How many answers have come from one so far, if they are compared.
static ANSWERS: AtomicUsize = AtomicUsize::new(0);

/// Reads the option for it.
pub fn choose(option: &str) -> bool {
    let way = match option {
        "--flat" => 1,
        "--compare-flat" => 2,
        _ => return false,
    };
    WAY.store(way, Ordering::Relaxed);
    true
}

/// Says how many answers there were.
pub fn show() {
    if WAY.load(Ordering::Relaxed) == 2 {
        println!("{} answers compared", ANSWERS.load(Ordering::Relaxed));
    }
}

/// The flat state of a test.
pub struct Watched {
    flat: Option<Arc<Flat>>,
    folder: String,
}

impl Watched {
    /// Makes one, if there should be any.
    pub fn new(state: &mut State) -> Result<Watched, String> {
        let folder = std::env::temp_dir().join(format!("flat-{}", std::process::id()));
        let folder = folder.display().to_string();
        let way = WAY.load(Ordering::Relaxed);
        if way == 0 {
            return Ok(Watched { flat: None, folder });
        }
        let flat = state.make_flat(&folder, *b"any sixteen byte")?;
        if way == 2 {
            flat.check();
        }
        Ok(Watched {
            flat: Some(flat),
            folder,
        })
    }

    /// The same for a node that has just opened its state in some folder.
    pub fn in_node(node: &mut Node, folder: &str) -> Result<Watched, String> {
        let folder = format!("{folder}/flat");
        let way = WAY.load(Ordering::Relaxed);
        if way == 0 {
            return Ok(Watched { flat: None, folder });
        }
        node.use_flat(FlatPlace {
            folder: folder.clone(),
            secret: *b"any sixteen byte",
            least: 0,
        })?;
        let (filler, views) = node.take_filler(1).ok_or("there was a flat state")?;
        for view in views {
            filler.work(view);
        }
        let flat = Arc::clone(filler.flat());
        filler.finish()?;
        if way == 2 {
            flat.check();
        }
        Ok(Watched {
            flat: Some(flat),
            folder,
        })
    }

    /// Whether it had no wrong answer.
    pub fn end(&self) -> Result<(), String> {
        let Some(flat) = &self.flat else {
            return Ok(());
        };
        let [right, wrong, _] = flat.counts();
        ANSWERS.fetch_add(right, Ordering::Relaxed);
        if wrong > 0 {
            return Err(format!("the flat state had {wrong} wrong answers"));
        }
        if flat.is_off() {
            return Err(String::from("the flat state was wrong"));
        }
        Ok(())
    }
}

impl Drop for Watched {
    fn drop(&mut self) {
        if self.flat.is_some() {
            let _ = std::fs::remove_dir_all(&self.folder);
        }
    }
}
