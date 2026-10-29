use super::*;
use rusqlite::params;

fn limits() -> Limits {
    Limits {
        target: 2 * MIB,
        pressure: 3 * MIB / 2,
        trim_to: MIB,
        wal: MIB / 4,
    }
}

fn database(path: &Path) -> Connection {
    let mut connection = Connection::open(path).unwrap();
    configure(&connection).unwrap();
    connection
        .pragma_update(None, "journal_mode", "WAL")
        .unwrap();
    let tx = connection.transaction().unwrap();
    crate::traffic::schema(&tx).unwrap();
    tx.execute_batch(
        "CREATE TABLE protected_state(id INTEGER PRIMARY KEY, value BLOB);
        INSERT INTO protected_state VALUES(1,zeroblob(16384));
        INSERT INTO traffic_clients VALUES('client','lan','10.0.0.2',NULL,NULL,1,1);
        INSERT INTO traffic_totals VALUES('client','','','100','200');",
    )
    .unwrap();
    tx.commit().unwrap();
    connection
}

#[test]
fn sustained_history_writes_stay_near_page_budget_including_wal() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("budget.db");
    let mut connection = database(&path);
    let limits = limits();
    let mut peak = 0;
    // Many more bytes are written than the scaled 2 MiB budget. Real indexed
    // traffic rows exercise page reuse, history eviction and WAL checkpointing.
    for batch in 0..160_i64 {
        admit_history(&mut connection, Some(&path), limits, batch * 60, 256 * 1024).unwrap();
        let tx = connection.transaction().unwrap();
        for item in 0..4 {
            let node = format!("{batch}-{item}-{}", "n".repeat(2048));
            tx.execute(
                "INSERT INTO traffic_minutes VALUES(?1,'client',?2,'','1','2')",
                params![batch * 60, node],
            )
            .unwrap();
        }
        tx.commit().unwrap();
        let committed = usage(&connection, Some(&path), limits).unwrap();
        assert!(committed.disk_bytes <= limits.target, "usage={committed:?}");
        let result = maintain(&mut connection, Some(&path), limits, batch * 60).unwrap();
        peak = peak.max(result.after.disk_bytes);
        assert!(
            result.after.disk_bytes <= limits.target,
            "usage={:?}",
            result.after
        );
    }
    // Admission may prune before the later maintenance call, so inspect the
    // retained rows rather than only that call's deletion count.
    let retained: i64 = connection
        .query_row("SELECT count(*) FROM traffic_minutes", [], |row| row.get(0))
        .unwrap();
    assert!(retained < 160 * 4);
    assert!(
        peak > limits.trim_to,
        "test must actually exercise pressure"
    );
    assert_eq!(
        connection
            .query_row("SELECT length(value) FROM protected_state", [], |row| row
                .get::<_, i64>(
                0
            ))
            .unwrap(),
        16384
    );
    assert_eq!(
        connection
            .query_row(
                "SELECT upload||','||download FROM traffic_totals",
                [],
                |row| row.get::<_, String>(0)
            )
            .unwrap(),
        "100,200"
    );
    assert_eq!(
        connection
            .query_row("PRAGMA integrity_check", [], |row| row.get::<_, String>(0))
            .unwrap(),
        "ok"
    );
}

#[test]
fn projected_batch_pressure_reclaims_history_before_the_current_threshold() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("projected.db");
    let mut connection = database(&path);
    let limits = limits();
    for index in 0..1000_i64 {
        let node = format!("{index}-{}", "n".repeat(2048));
        connection
            .execute(
                "INSERT INTO traffic_minutes VALUES(?1,'client',?2,'','1','2')",
                params![index * 60, node],
            )
            .unwrap();
        if usage(&connection, Some(&path), limits).unwrap().live_bytes > MIB {
            break;
        }
    }
    connection
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
        .unwrap();
    let before = usage(&connection, Some(&path), limits).unwrap();
    assert!(before.live_bytes < limits.pressure);
    let reserve = limits.target - before.live_bytes + 65536;
    admit_history(&mut connection, Some(&path), limits, 100, reserve).unwrap();
    let after = usage(&connection, Some(&path), limits).unwrap();
    assert!(after.live_bytes < before.live_bytes);
    assert!(after.live_bytes + reserve <= limits.target);
}

#[test]
fn pinned_wal_defers_optional_history_but_keeps_core_writes_available() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("pinned.db");
    let mut connection = database(&path);
    let limits = limits();
    connection
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA wal_autocheckpoint=0")
        .unwrap();
    let reader = Connection::open(&path).unwrap();
    reader
        .execute_batch("BEGIN; SELECT * FROM protected_state")
        .unwrap();
    for _ in 0..12 {
        connection
            .execute(
                "UPDATE protected_state SET value=randomblob(65536) WHERE id=1",
                [],
            )
            .unwrap();
    }
    let result = maintain(&mut connection, Some(&path), limits, 100).unwrap();
    assert!(result.checkpoint_busy);
    {
        let tx = connection.transaction().unwrap();
        let error = ensure_optional_history_capacity_with_limits(&tx, limits).unwrap_err();
        assert!(error.to_string().contains("storage_pressure"));
        tx.commit().unwrap();
    }
    let error = admit_history(&mut connection, Some(&path), limits, 100, 4096).unwrap_err();
    assert!(error.to_string().contains("storage_pressure"));
    // There is deliberately no max_page_count restriction on the shared DB.
    connection
        .execute("INSERT INTO protected_state VALUES(2,'lease renewed')", [])
        .unwrap();
    reader.execute_batch("COMMIT").unwrap();
    let result = maintain(&mut connection, Some(&path), limits, 101).unwrap();
    assert!(!result.checkpoint_busy);
    assert!(result.after.wal_bytes <= limits.wal);
    ensure_optional_history_capacity_with_limits(&connection, limits).unwrap();
    admit_history(&mut connection, Some(&path), limits, 101, 4096).unwrap();
}

#[test]
fn small_legacy_database_migrates_and_deleted_pages_reclaim_space() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("legacy.db");
    let mut connection = Connection::open(&path).unwrap();
    connection
        .execute_batch("CREATE TABLE live(value BLOB); INSERT INTO live VALUES(zeroblob(2097152))")
        .unwrap();
    assert_eq!(pragma_u64(&connection, "auto_vacuum").unwrap(), 0);
    configure(&connection).unwrap();
    assert_eq!(pragma_u64(&connection, "auto_vacuum").unwrap(), 2);
    let original = path.metadata().unwrap().len();
    connection.execute("DELETE FROM live", []).unwrap();
    for _ in 0..3 {
        maintain(&mut connection, Some(&path), Limits::default(), 100).unwrap();
    }
    assert!(path.metadata().unwrap().len() < original / 2);
    assert_eq!(
        connection
            .query_row("PRAGMA integrity_check", [], |row| row.get::<_, String>(0))
            .unwrap(),
        "ok"
    );
}

#[test]
fn large_legacy_database_reports_need_for_offline_compaction() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("large-legacy.db");
    let connection = Connection::open(&path).unwrap();
    connection
        .execute_batch("CREATE TABLE live(value BLOB); INSERT INTO live VALUES(zeroblob(17825792))")
        .unwrap();
    configure(&connection).unwrap();
    assert_eq!(pragma_u64(&connection, "auto_vacuum").unwrap(), 0);
    connection.execute("DELETE FROM live", []).unwrap();
    let observed = usage(&connection, Some(&path), Limits::default()).unwrap();
    assert!(observed.maintenance_required);
    assert!(!observed.incremental_vacuum);
    assert!(observed.reusable_bytes >= 16 * MIB);
}

#[tokio::test]
async fn store_reports_the_default_budget_without_capping_dhcp_storage() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("store.db");
    let store = crate::store::Store::open(&path).await.unwrap();
    let observed = store.storage_usage().await.unwrap();
    assert_eq!(observed.target_bytes, 200 * MIB);
    assert_eq!(observed.pressure_bytes, 160 * MIB);
    assert_eq!(observed.trim_to_bytes, 128 * MIB);
    assert!(observed.incremental_vacuum);
    assert!(!observed.target_exceeded);
    let result = store.maintain_capacity(100).await.unwrap();
    assert_eq!(result.history_rows_removed, 0);
}
