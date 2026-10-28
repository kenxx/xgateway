use super::*;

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
    tx.execute_batch(
        "CREATE TABLE protected_state(id INTEGER PRIMARY KEY, value BLOB);
        INSERT INTO protected_state VALUES(1,zeroblob(16384));",
    )
    .unwrap();
    tx.commit().unwrap();
    connection
}

#[test]
fn pinned_wal_reports_pressure_but_keeps_core_writes_available() {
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
    assert!(result.after.pressure);
    {
        let tx = connection.transaction().unwrap();
        let error = ensure_optional_history_capacity_with_limits(&tx, limits).unwrap_err();
        assert!(error.to_string().contains("storage_pressure"));
        tx.commit().unwrap();
    }
    // There is deliberately no max_page_count restriction on the shared DB.
    connection
        .execute("INSERT INTO protected_state VALUES(2,'lease renewed')", [])
        .unwrap();
    reader.execute_batch("COMMIT").unwrap();
    let result = maintain(&mut connection, Some(&path), limits, 101).unwrap();
    assert!(!result.checkpoint_busy);
    assert!(result.after.wal_bytes <= limits.wal);
    ensure_optional_history_capacity_with_limits(&connection, limits).unwrap();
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
