//! Authenticated SSE quotas and bounded durable/live replay.
use super::super::{auth::Identity, map_error, now, persistence::ApiError};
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
    sync::{Arc, Mutex, atomic::Ordering},
    time::Duration,
};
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
    let (epoch, last) = match last {
        Some(last) => {
            let (epoch, id) = last
                .split_once(':')
                .ok_or_else(|| ApiError::new("invalid_argument", "invalid event ID", 400))?;
            (
                Some(epoch),
                Some(
                    id.parse::<u64>()
                        .map_err(|_| ApiError::new("invalid_argument", "invalid event ID", 400))?,
                ),
            )
        }
        None => (None, None),
    };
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
    let replay = transport
        .app
        .control
        .open_replay(epoch, last, types.clone(), now())
        .await
        .map_err(map_error)?;
    let app = transport.app.clone();
    let stream = event_generator(app, identity, types, replay, lease);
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
                .id(format!("{}:{}", replay.event_epoch, event.id))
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
                    let event=Event::default().event("stream.ready").id(format!("{}:{}",state.epoch,state.watermark))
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
                                    .id(format!("{}:{}", state.epoch, event.id))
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
                tokio::time::sleep(Duration::from_millis(100)).await;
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
                                        .id(format!("{}:{}", state.epoch, event.id))
                                        .json_data(event.data)
                                        .expect("event"),
                                );
                            }
                            state.queue.push_back(
                                Event::default()
                                    .event("stream.checkpoint")
                                    .id(format!("{}:{}", state.epoch, state.position))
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
