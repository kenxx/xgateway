//! Configuration watches must not react to the daemon reading its own inputs.

use notify::{
    Event, EventKind,
    event::{AccessKind, AccessMode},
};

pub(super) fn should_reload(event: &Event) -> bool {
    // notify's Linux watcher reports OPEN even for read-only access. Validation
    // and source inspection read these same files, so forwarding OPEN creates
    // a self-sustaining validate/reload loop, even when the inputs are unchanged.
    event.need_rescan()
        || matches!(
            event.kind,
            EventKind::Any
                | EventKind::Create(_)
                | EventKind::Modify(_)
                | EventKind::Remove(_)
                | EventKind::Access(AccessKind::Close(AccessMode::Write))
        )
}

pub(super) fn enqueue(
    sender: &tokio::sync::mpsc::Sender<Event>,
    rescan: &tokio::sync::Notify,
    result: notify::Result<Event>,
) {
    match result {
        Ok(event) if event.need_rescan() => rescan.notify_one(),
        Ok(event) if should_reload(&event) => {
            if let Err(tokio::sync::mpsc::error::TrySendError::Full(_)) = sender.try_send(event) {
                rescan.notify_one();
            }
        }
        Ok(_) => {}
        Err(error) => {
            tracing::warn!(%error, "configuration watcher requested a rescan after an error");
            rescan.notify_one();
        }
    }
}

pub(super) fn sync_parents<'a>(
    watcher: &mut impl notify::Watcher,
    registered: &mut std::collections::BTreeSet<std::path::PathBuf>,
    inputs: impl IntoIterator<Item = &'a std::path::Path>,
) -> notify::Result<()> {
    use notify::RecursiveMode;
    use std::{collections::BTreeSet, path::Path};
    let wanted: BTreeSet<_> = inputs
        .into_iter()
        .filter_map(Path::parent)
        .map(|parent| {
            if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            }
        })
        .map(Path::to_owned)
        .collect();
    let mut first_error = None;
    for parent in wanted.difference(registered).cloned().collect::<Vec<_>>() {
        match watcher.watch(&parent, RecursiveMode::NonRecursive) {
            Ok(()) => {
                registered.insert(parent);
            }
            Err(error) => {
                first_error.get_or_insert(error);
            }
        }
    }
    if let Some(error) = first_error {
        // Keep earlier watches until all new locations are covered.
        return Err(error);
    }
    for parent in registered.difference(&wanted).cloned().collect::<Vec<_>>() {
        match watcher.unwatch(&parent) {
            Ok(()) => {
                registered.remove(&parent);
            }
            Err(error) => {
                first_error.get_or_insert(error);
            }
        }
    }
    if let Some(error) = first_error {
        return Err(error);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use notify::event::{
        CreateKind, DataChange, Flag, MetadataKind, ModifyKind, RemoveKind, RenameMode,
    };

    #[test]
    fn read_access_is_not_a_configuration_change() {
        for access in [
            AccessKind::Any,
            AccessKind::Read,
            AccessKind::Open(AccessMode::Any),
            AccessKind::Open(AccessMode::Read),
            AccessKind::Open(AccessMode::Write),
            AccessKind::Close(AccessMode::Read),
        ] {
            assert!(!should_reload(&Event::new(EventKind::Access(access))));
        }
    }

    #[test]
    fn changes_and_rescan_still_request_reload() {
        for kind in [
            EventKind::Any,
            EventKind::Create(CreateKind::File),
            EventKind::Modify(ModifyKind::Data(DataChange::Any)),
            EventKind::Modify(ModifyKind::Metadata(MetadataKind::Any)),
            EventKind::Modify(ModifyKind::Name(RenameMode::Both)),
            EventKind::Remove(RemoveKind::File),
            EventKind::Access(AccessKind::Close(AccessMode::Write)),
        ] {
            assert!(should_reload(&Event::new(kind)));
        }
        // Queue overflow has no changed path; the supervisor must still rescan.
        let overflow = Event::new(EventKind::Other).set_flag(Flag::Rescan);
        assert!(overflow.paths.is_empty());
        assert!(should_reload(&overflow));
    }

    #[tokio::test]
    async fn event_overflow_keeps_one_rescan_signal() {
        use futures::FutureExt;
        let (send, mut receive) = tokio::sync::mpsc::channel(1);
        let rescan = tokio::sync::Notify::new();
        enqueue(
            &send,
            &rescan,
            Ok(Event::new(EventKind::Access(AccessKind::Read))),
        );
        assert!(receive.try_recv().is_err());
        for _ in 0..8 {
            enqueue(&send, &rescan, Ok(Event::new(EventKind::Any)));
        }
        assert!(receive.try_recv().is_ok());
        assert!(receive.try_recv().is_err());
        tokio::time::timeout(std::time::Duration::from_secs(1), rescan.notified())
            .await
            .unwrap();
        assert!(rescan.notified().now_or_never().is_none());
        enqueue(
            &send,
            &rescan,
            Ok(Event::new(EventKind::Other).set_flag(Flag::Rescan)),
        );
        tokio::time::timeout(std::time::Duration::from_secs(1), rescan.notified())
            .await
            .unwrap();
    }

    #[cfg(target_os = "linux")]
    mod linux {
        use super::*;
        use notify::{RecursiveMode, Watcher};
        use std::{
            path::Path,
            sync::mpsc,
            time::{Duration, Instant},
        };

        fn watch(
            directory: &Path,
        ) -> (
            notify::RecommendedWatcher,
            mpsc::Receiver<notify::Result<Event>>,
        ) {
            let (sender, receiver) = mpsc::channel();
            let mut watcher = notify::recommended_watcher(move |event| {
                let _ = sender.send(event);
            })
            .unwrap();
            watcher
                .watch(directory, RecursiveMode::NonRecursive)
                .unwrap();
            (watcher, receiver)
        }

        fn receive_matching(
            receiver: &mpsc::Receiver<notify::Result<Event>>,
            predicate: impl Fn(&Event) -> bool,
        ) -> Event {
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                let event = receiver
                    .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    .expect("expected native filesystem event")
                    .expect("native filesystem watcher failed");
                if predicate(&event) {
                    return event;
                }
            }
        }

        #[test]
        fn failed_watch_can_be_retried_and_old_parents_are_removed() {
            let root = tempfile::tempdir().unwrap();
            let old = root.path().join("old");
            let late = root.path().join("late");
            let working = root.path().join("working");
            std::fs::create_dir(&old).unwrap();
            std::fs::create_dir(&working).unwrap();
            let mut watcher = notify::recommended_watcher(|_| {}).unwrap();
            let mut registered = std::collections::BTreeSet::new();
            let previous = old.join("config.yaml");
            let next = late.join("config.yaml");
            let another = working.join("rules.yaml");
            sync_parents(&mut watcher, &mut registered, [previous.as_path()]).unwrap();
            assert!(
                sync_parents(
                    &mut watcher,
                    &mut registered,
                    [next.as_path(), another.as_path()]
                )
                .is_err()
            );
            assert!(registered.contains(&old));
            assert!(!registered.contains(&late));
            assert!(registered.contains(&working));
            std::fs::create_dir(&late).unwrap();
            sync_parents(&mut watcher, &mut registered, [next.as_path()]).unwrap();
            assert_eq!(registered, [late].into());
        }

        #[test]
        fn native_config_reads_do_not_schedule_reload() {
            let directory = tempfile::tempdir().unwrap();
            let config = directory.path().join("config.yaml");
            let barrier = directory.path().join("barrier");
            std::fs::write(&barrier, "before").unwrap();
            std::fs::write(&config, "rules: [MATCH,DIRECT]\n").unwrap();
            let (_watcher, receiver) = watch(directory.path());

            // Source inspection and candidate validation each read the config.
            // A genuine OPEN notification must arrive, but none may request a
            // reload. Before the fix, every iteration would enqueue another.
            for _ in 0..3 {
                std::fs::read(&config).unwrap();
                let event = receive_matching(&receiver, |event| event.paths.contains(&config));
                assert!(matches!(event.kind, EventKind::Access(AccessKind::Open(_))));
                assert!(!should_reload(&event), "read triggered reload: {event:?}");
            }
            std::fs::write(&barrier, "after").unwrap();
            receive_matching(&receiver, |event| {
                if event.paths.contains(&config) {
                    assert!(!should_reload(event), "read triggered reload: {event:?}");
                }
                event.paths.contains(&barrier)
                    && matches!(event.kind, EventKind::Modify(ModifyKind::Data(_)))
            });
        }

        #[test]
        fn native_write_and_atomic_replace_still_schedule_reload() {
            let directory = tempfile::tempdir().unwrap();
            let config = directory.path().join("config.yaml");
            let replacement = directory.path().join("config.tmp");
            std::fs::write(&config, "before\n").unwrap();
            std::fs::write(&replacement, "replacement\n").unwrap();
            let (_watcher, receiver) = watch(directory.path());

            std::fs::write(&config, "after\n").unwrap();
            let written = receive_matching(&receiver, |event| {
                event.paths.contains(&config)
                    && matches!(event.kind, EventKind::Modify(ModifyKind::Data(_)))
            });
            assert!(should_reload(&written));

            std::fs::rename(&replacement, &config).unwrap();
            let renamed = receive_matching(&receiver, |event| {
                event.paths.contains(&config)
                    && matches!(event.kind, EventKind::Modify(ModifyKind::Name(_)))
            });
            assert!(should_reload(&renamed));
        }
    }
}
