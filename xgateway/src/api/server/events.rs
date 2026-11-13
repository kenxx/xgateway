//! Authenticated SSE quotas and bounded durable/live replay.
use super::super::{
    auth::Identity,
    map_error, now,
    persistence::{ApiError, ControlMetadata, ControlStore, EventCursor},
};
use super::{App, audit::ReplayLease, routing::Transport};
use axum::response::{
    IntoResponse, Response, Sse,
    sse::{Event, KeepAlive},
};
use futures::Stream;
use serde_json::json;
use std::{
    collections::BTreeMap,
    convert::Infallible,
    sync::{Arc, Mutex, Weak, atomic::Ordering},
    time::Duration,
};
use tokio::sync::watch;

#[derive(Clone)]
enum PublicationUpdate {
    Pending,
    Ready(ControlMetadata),
    Unavailable,
}

/// All subscribers share one publication-watermark poll. Durable rows remain
/// authoritative; notifications only decide when a subscriber needs to catch up.
#[derive(Default)]
pub(super) struct EventUpdates {
    sender: Mutex<Weak<watch::Sender<PublicationUpdate>>>,
    #[cfg(test)]
    polls: Arc<std::sync::atomic::AtomicUsize>,
}
impl EventUpdates {
    fn subscribe(self: &Arc<Self>, control: ControlStore) -> watch::Receiver<PublicationUpdate> {
        let mut existing = self.sender.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(sender) = existing.upgrade()
            && sender.receiver_count() > 0
        {
            return sender.subscribe();
        }
        let (sender, receiver) = watch::channel(PublicationUpdate::Pending);
        let sender = Arc::new(sender);
        *existing = Arc::downgrade(&sender);
        #[cfg(test)]
        let polls = self.polls.clone();
        let owner = self.clone();
        tokio::spawn(async move {
            loop {
                let update = tokio::select! {
                    biased;
                    _ = sender.closed() => {
                        if owner.retire_if_idle(&sender) { return; }
                        continue;
                    },
                    result = control.metadata() => match result {
                        Ok(metadata) => PublicationUpdate::Ready(metadata),
                        Err(_) => PublicationUpdate::Unavailable,
                    },
                };
                #[cfg(test)]
                polls.fetch_add(1, Ordering::Relaxed);
                // Wake idle streams too so token revocation and shutdown are
                // checked promptly, without an extra database query per stream.
                sender.send_replace(update);
                tokio::select! {
                    _ = sender.closed() => {
                        if owner.retire_if_idle(&sender) { return; }
                    },
                    _ = tokio::time::sleep(Duration::from_millis(100)) => {},
                }
            }
        });
        receiver
    }
    fn retire_if_idle(&self, sender: &Arc<watch::Sender<PublicationUpdate>>) -> bool {
        // `closed()` can complete during a transient zero-receiver gap. Make
        // the final exit decision atomic with registration of new subscribers.
        let mut existing = self.sender.lock().unwrap_or_else(|p| p.into_inner());
        if sender.receiver_count() != 0 {
            return false;
        }
        if existing
            .upgrade()
            .is_some_and(|current| Arc::ptr_eq(&current, sender))
        {
            *existing = Weak::new();
        }
        true
    }
    #[cfg(test)]
    pub(super) fn poll_count(&self) -> usize {
        self.polls.load(Ordering::Relaxed)
    }
}

fn cursor(epoch: &str, sequence: u64) -> String {
    EventCursor {
        epoch: epoch.into(),
        sequence,
    }
    .to_string()
}
struct StreamLease {
    principal: String,
    streams: Arc<Mutex<BTreeMap<String, usize>>>,
}
impl Drop for StreamLease {
    fn drop(&mut self) {
        if let Ok(mut streams) = self.streams.lock()
            && let Some(n) = streams.get_mut(&self.principal)
        {
            *n -= 1;
            if *n == 0 {
                streams.remove(&self.principal);
            }
        }
    }
}
pub(super) async fn event_stream(
    transport: &Transport,
    identity: Identity,
    mut query: BTreeMap<String, String>,
    last: Option<&str>,
) -> Result<Response, ApiError> {
    let types = query
        .remove("types")
        .map(|v| v.split(',').map(str::to_owned).collect::<Vec<_>>())
        .unwrap_or_default();
    let families = [
        "config",
        "provider",
        "selection",
        "node",
        "host",
        "flow",
        "dns",
        "dhcp",
        "operation",
    ];
    if !query.is_empty() || types.iter().any(|v| !families.contains(&v.as_str())) {
        return Err(ApiError::new("invalid_argument", "unknown event type", 400));
    }
    let last = last.map(EventCursor::parse).transpose()?;
    let lease = {
        let mut streams = transport
            .app
            .streams
            .lock()
            .map_err(|_| ApiError::new("internal", "stream state unavailable", 500))?;
        if streams.values().sum::<usize>() >= 128
            || streams.get(&identity.actor).copied().unwrap_or(0) >= 4
        {
            return Err(ApiError::new(
                "resource_limit",
                "event stream quota full",
                429,
            ));
        }
        *streams.entry(identity.actor.clone()).or_default() += 1;
        StreamLease {
            principal: identity.actor.clone(),
            streams: transport.app.streams.clone(),
        }
    };
    // The quota lease is released if replay preparation fails. No mutex crosses await.
    // Register before capturing the replay frontier: a publication between
    // replay and live delivery is still present in the shared watermark.
    let updates = transport
        .app
        .event_updates
        .subscribe(transport.app.control.clone());
    let replay = transport
        .app
        .control
        .open_replay(
            last.as_ref().map(|id| id.epoch.as_str()),
            last.as_ref().map(|id| id.sequence),
            types.clone(),
            now(),
        )
        .await
        .map_err(map_error)?;
    let app = transport.app.clone();
    let stream = event_generator(app, identity, types, replay, lease, updates);
    Ok(Sse::new(stream)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .event(Event::default().event("heartbeat").data("{}")),
        )
        .into_response())
}
fn event_generator(
    app: App,
    identity: Identity,
    types: Vec<String>,
    replay: super::super::persistence::ReplaySnapshot,
    lease: StreamLease,
    updates: watch::Receiver<PublicationUpdate>,
) -> impl Stream<Item = Result<Event, Infallible>> + Send + 'static {
    struct Cursor {
        app: App,
        identity: Identity,
        types: Vec<String>,
        epoch: String,
        position: u64,
        watermark: u64,
        pin: ReplayLease,
        queue: std::collections::VecDeque<Event>,
        ready: bool,
        started: tokio::time::Instant,
        _lease: StreamLease,
        closed: bool,
        overflow: bool,
        updates: watch::Receiver<PublicationUpdate>,
    }
    let overflow = replay
        .events
        .iter()
        .map(|event| event.data.to_string().len())
        .sum::<usize>()
        > 1024 * 1024;
    let mut queue = std::collections::VecDeque::new();
    for event in replay.events.iter().filter(|_| !overflow) {
        queue.push_back(
            Event::default()
                .event(&event.event_type)
                .id(event.id.to_string())
                .json_data(&event.data)
                .expect("serializable event"),
        );
    }
    let state = Cursor {
        app: app.clone(),
        identity,
        types,
        epoch: replay.event_epoch,
        position: replay.through,
        watermark: replay.frontier,
        pin: ReplayLease {
            control: app.control.clone(),
            pin: Some(replay.pin_id),
        },
        queue,
        ready: replay.complete,
        started: tokio::time::Instant::now(),
        _lease: lease,
        closed: false,
        overflow,
        updates,
    };
    futures::stream::unfold(state, |mut state| async move {
        loop {
            if state.closed || state.app.stopping.load(Ordering::Acquire) {
                return None;
            }
            if !state.app.tokens.load().valid_identity(&state.identity) {
                return None;
            }
            if state.overflow {
                state.closed = true;
                return Some((
                    Ok(Event::default().event("resync-required").data("{}")),
                    state,
                ));
            }
            if let Some(event) = state.queue.pop_front() {
                return Some((Ok(event), state));
            }
            if let Some(pin) = state.pin.pin.clone() {
                if state.started.elapsed() > Duration::from_secs(30) {
                    state.closed = true;
                    return Some((
                        Ok(Event::default().event("resync-required").data("{}")),
                        state,
                    ));
                }
                if state.ready {
                    let _ = state.app.control.release_pin(&pin).await;
                    state.pin.pin = None;
                    let event=Event::default().event("stream.ready").id(cursor(&state.epoch,state.watermark))
                        .json_data(json!({"event_epoch":state.epoch,"watermark":state.watermark.to_string()})).expect("ready");
                    return Some((Ok(event), state));
                }
                match state
                    .app
                    .control
                    .replay_page(&pin, state.position, state.types.clone(), 512, now())
                    .await
                {
                    Ok(page) => {
                        if page
                            .events
                            .iter()
                            .map(|event| event.data.to_string().len())
                            .sum::<usize>()
                            > 1024 * 1024
                        {
                            state.closed = true;
                            return Some((
                                Ok(Event::default().event("resync-required").data("{}")),
                                state,
                            ));
                        }
                        state.position = page.through;
                        state.ready = page.complete;
                        for event in page.events {
                            state.queue.push_back(
                                Event::default()
                                    .event(event.event_type)
                                    .id(event.id.to_string())
                                    .json_data(event.data)
                                    .expect("event"),
                            );
                        }
                    }
                    Err(_) => {
                        state.closed = true;
                        return Some((
                            Ok(Event::default().event("resync-required").data("{}")),
                            state,
                        ));
                    }
                }
            } else {
                let update = state.updates.borrow_and_update().clone();
                match update {
                    PublicationUpdate::Ready(metadata)
                        if metadata.event_epoch != state.epoch
                            || metadata.pruned_through > state.position =>
                    {
                        state.overflow = true;
                        continue;
                    }
                    PublicationUpdate::Ready(metadata)
                        if metadata.published_frontier > state.position => {}
                    PublicationUpdate::Unavailable => {
                        state.overflow = true;
                        continue;
                    }
                    _ => {
                        if state.updates.changed().await.is_err() {
                            return None;
                        }
                        continue;
                    }
                }
                match state
                    .app
                    .control
                    .events_page(state.position, state.types.clone(), 512, now())
                    .await
                {
                    Ok(page) => {
                        let bytes = page
                            .events
                            .iter()
                            .map(|e| e.data.to_string().len())
                            .sum::<usize>();
                        if !page.complete || bytes > 1024 * 1024 {
                            state.closed = true;
                            return Some((
                                Ok(Event::default().event("resync-required").data("{}")),
                                state,
                            ));
                        }
                        if page.through > state.position {
                            state.position = page.through;
                            for event in page.events {
                                state.queue.push_back(
                                    Event::default()
                                        .event(event.event_type)
                                        .id(event.id.to_string())
                                        .json_data(event.data)
                                        .expect("event"),
                                );
                            }
                            state.queue.push_back(
                                Event::default()
                                    .event("stream.checkpoint")
                                    .id(cursor(&state.epoch, state.position))
                                    .data("{}"),
                            );
                        }
                    }
                    Err(_) => {
                        state.closed = true;
                        return Some((
                            Ok(Event::default().event("resync-required").data("{}")),
                            state,
                        ));
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_completed_close_notification_cannot_retire_a_new_subscriber() {
        let updates = EventUpdates::default();
        let (sender, receiver) = watch::channel(PublicationUpdate::Pending);
        let sender = Arc::new(sender);
        *updates.sender.lock().unwrap() = Arc::downgrade(&sender);
        drop(receiver);
        sender.closed().await;
        // Reproduce registration racing after closed() completed but before
        // the publisher decides to exit.
        let replacement = sender.subscribe();
        assert!(!updates.retire_if_idle(&sender));
        assert!(updates.sender.lock().unwrap().upgrade().is_some());
        drop(replacement);
        assert!(updates.retire_if_idle(&sender));
        assert!(updates.sender.lock().unwrap().upgrade().is_none());
    }
}
