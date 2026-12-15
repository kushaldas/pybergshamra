//! Per-document serialization of pybergshamra's own document operations.
//!
//! `sign_document` and `sign_enveloped_document` serialize a pyuppsala
//! document, sign the snapshot with the GIL released, and then update the
//! live document. Two such calls on the same document could otherwise both
//! capture the unsigned XML and both splice their signature in, leaving two
//! enveloped signatures that each exclude only themselves and therefore both
//! fail to verify. Likewise, `verify_document` inspects a document and then
//! streams C14N from it; a concurrent signer splicing a new signature in
//! between those two steps would combine an old signature plan with a digest
//! of the updated tree.
//!
//! Each document therefore has one readers-writer lock keyed by its Python
//! object address: concurrent `verify_document` / `verify_all_document`
//! readers may run in parallel, while `sign_document` /
//! `sign_enveloped_document` writers run exclusively. Waiting always happens
//! with the GIL released so a thread holding the document can always make
//! progress.
//!
//! This covers pybergshamra's own operations only. Mutating a document
//! through pyuppsala (including element proxies) while one of these calls is
//! in progress is the caller's responsibility to avoid, exactly as with any
//! other mutable object shared between threads.

use pyo3::prelude::*;
use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};

struct LockState {
    readers: usize,
    writer: bool,
    waiting_writers: usize,
}

struct Slot {
    state: Mutex<LockState>,
    changed: Condvar,
}

static REGISTRY: OnceLock<Mutex<HashMap<usize, Weak<Slot>>>> = OnceLock::new();

fn registry() -> &'static Mutex<HashMap<usize, Weak<Slot>>> {
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn slot_for(document: &Bound<'_, PyAny>) -> Arc<Slot> {
    let key = document.as_ptr() as usize;
    let mut map = registry()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    // Drop slots whose last guard has gone, so the registry stays bounded
    // by the number of documents currently being operated on.
    map.retain(|_, weak| weak.strong_count() > 0);
    match map.get(&key).and_then(Weak::upgrade) {
        Some(slot) => slot,
        None => {
            let slot = Arc::new(Slot {
                state: Mutex::new(LockState {
                    readers: 0,
                    writer: false,
                    waiting_writers: 0,
                }),
                changed: Condvar::new(),
            });
            map.insert(key, Arc::downgrade(&slot));
            slot
        }
    }
}

/// Holds a document exclusively for a mutating operation; dropping it wakes
/// waiting readers and writers. The guard is `Send`, so it can be acquired
/// inside `Python::detach` and carried back under the GIL.
pub struct DocumentGuard {
    slot: Arc<Slot>,
}

impl Drop for DocumentGuard {
    fn drop(&mut self) {
        let mut state = self
            .slot
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.writer = false;
        drop(state);
        self.slot.changed.notify_all();
    }
}

/// Holds a shared read lock on a document across inspection and streaming so
/// concurrent signers cannot mutate the tree mid-operation while concurrent
/// verifiers can still run in parallel.
pub struct DocumentReadGuard {
    slot: Arc<Slot>,
}

impl Drop for DocumentReadGuard {
    fn drop(&mut self) {
        let mut state = self
            .slot
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.readers -= 1;
        let wake = state.readers == 0;
        drop(state);
        if wake {
            self.slot.changed.notify_all();
        }
    }
}

/// Reserve `document` exclusively for one pybergshamra mutating operation.
///
/// Waiting happens with the GIL released, so a thread that is still holding
/// the document (and is itself detached while signing/verifying, or is back
/// under the GIL to splice the result in) can always make progress; the GIL
/// is reacquired before the guard is returned.
pub fn acquire(py: Python<'_>, document: &Bound<'_, PyAny>) -> DocumentGuard {
    let slot = slot_for(document);
    py.detach(move || {
        let mut state = slot
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.waiting_writers += 1;
        while state.writer || state.readers > 0 {
            state = slot
                .changed
                .wait(state)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        state.waiting_writers -= 1;
        state.writer = true;
        drop(state);
        DocumentGuard { slot }
    })
}

/// Acquire a shared read guard on `document` for verification.
///
/// Multiple readers may hold the document concurrently, while writers wait
/// until active readers finish (and new readers yield to waiting writers so
/// signers cannot starve).
pub fn acquire_read(py: Python<'_>, document: &Bound<'_, PyAny>) -> DocumentReadGuard {
    let slot = slot_for(document);
    py.detach(move || {
        let mut state = slot
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while state.writer || state.waiting_writers > 0 {
            state = slot
                .changed
                .wait(state)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        state.readers += 1;
        drop(state);
        DocumentReadGuard { slot }
    })
}
