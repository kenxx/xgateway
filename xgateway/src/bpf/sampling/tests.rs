use super::*;

#[test]
fn dynamic_map_samples_are_deduplicated_and_bounded() {
    let sample = bounded_sample(
        [(1u32, 2u32), (1, 3), (2, 4)]
            .into_iter()
            .map(Ok::<_, aya::maps::MapError>),
        10,
        |_| true,
    )
    .unwrap();
    assert!(sample.complete);
    assert_eq!(sample.items, [(1, 2), (2, 4)]);
    let restarted = std::iter::repeat_with(|| Ok::<_, aya::maps::MapError>((1u32, 2u32)));
    let sample = bounded_sample(restarted, 10, |_| true).unwrap();
    assert!(!sample.complete);
    assert_eq!(sample.items, [(1, 2)]);
    assert!(sample.scanned <= 50_000);
    let sample = bounded_sample(
        [(1u32, 2u32)].into_iter().map(Ok::<_, aya::maps::MapError>),
        0,
        |_| true,
    )
    .unwrap();
    assert!(!sample.complete && sample.items.is_empty());
}
