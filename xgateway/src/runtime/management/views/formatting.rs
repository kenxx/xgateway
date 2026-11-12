//! Shared attribution and wall-clock DTO formatting.

use super::*;

pub(super) fn target_names(snapshot: &Snapshot) -> BTreeMap<u16, String> {
    snapshot
        .registry
        .all_entries()
        .into_iter()
        .map(|entry| (entry.target, entry.name))
        .collect()
}
pub(super) fn unknown_target(target: u16) -> Value {
    match target {
        0 => json!({"type":"direct"}),
        1 => json!({"type":"reject"}),
        _ => json!({"type":"unknown","encoded_target":target}),
    }
}
pub(super) fn target_at(
    target: u16,
    generation: u32,
    history: &BTreeMap<u32, Arc<HistoricalSnapshot>>,
) -> Value {
    if target < 2 {
        return unknown_target(target);
    }
    history
        .get(&generation)
        .and_then(|snapshot| {
            snapshot
                .registry
                .all_entries()
                .into_iter()
                .find(|entry| entry.target == target)
        })
        .map_or_else(
            || unknown_target(target),
            |entry| json!({"type":"group","name":entry.name}),
        )
}
pub(super) fn rule_json(
    generation: u32,
    index: u16,
    history: &BTreeMap<u32, Arc<HistoricalSnapshot>>,
) -> Value {
    if generation == 0 {
        return Value::Null;
    }
    history
        .get(&generation)
        .and_then(|snapshot| snapshot.rules.rule_labels().get(usize::from(index)))
        .map(|text| json!({"index":index,"text":text}))
        .unwrap_or(Value::Null)
}

pub(super) fn endpoint_json(address: SocketAddr) -> Value {
    json!({"ip":address.ip(),"port":address.port()})
}
pub(super) fn seconds_field(value: &mut Value, field: &str) {
    if let Some(seconds) = value[field].as_i64() {
        value[field] =
            json!(chrono::DateTime::from_timestamp(seconds, 0).map(|time| time.to_rfc3339()));
    }
}
pub(super) fn millis_time(value: u64) -> Option<String> {
    i64::try_from(value)
        .ok()
        .and_then(chrono::DateTime::from_timestamp_millis)
        .map(|time| time.to_rfc3339())
}
pub(super) fn boot_time_to_utc(value: u64, now: u64, wall: i64) -> Option<String> {
    let delta = i128::from(value) - i128::from(now);
    let millis = i128::from(wall) + delta / 1_000_000;
    i64::try_from(millis)
        .ok()
        .and_then(chrono::DateTime::from_timestamp_millis)
        .map(|time| time.to_rfc3339())
}
pub(super) fn system_time(value: SystemTime) -> String {
    chrono::DateTime::<chrono::Utc>::from(value).to_rfc3339()
}
