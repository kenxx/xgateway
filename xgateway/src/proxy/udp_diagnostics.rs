//! Drop counters; burst queue admissions additionally reserve bounded byte capacity.
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use tokio::sync::mpsc;

use super::PacketBuffer;

pub(super) static INVALID_RESPONSE: AtomicU64 = AtomicU64::new(0);
pub(super) static UNEXPECTED_RESPONSE: AtomicU64 = AtomicU64::new(0);
pub(super) static REPLAY_OR_SESSION: AtomicU64 = AtomicU64::new(0);
static QUEUE_FULL: AtomicU64 = AtomicU64::new(0);

pub(crate) fn snapshot() -> [(&'static str, u64); 4] {
    [
        ("queue_full", QUEUE_FULL.load(Relaxed)),
        ("invalid_encrypted_response", INVALID_RESPONSE.load(Relaxed)),
        ("unexpected_response", UNEXPECTED_RESPONSE.load(Relaxed)),
        ("replay_or_session", REPLAY_OR_SESSION.load(Relaxed)),
    ]
}

pub(super) fn enqueue(sender: &mpsc::Sender<PacketBuffer>, mut packet: PacketBuffer) {
    if sender.capacity() <= sender.max_capacity().saturating_sub(128)
        && !packet.reserve_extra_queue()
    {
        QUEUE_FULL.fetch_add(1, Relaxed);
        return;
    }
    if matches!(
        sender.try_send(packet),
        Err(mpsc::error::TrySendError::Full(_))
    ) {
        QUEUE_FULL.fetch_add(1, Relaxed);
    }
}
