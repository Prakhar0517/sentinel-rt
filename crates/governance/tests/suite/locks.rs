use sentinel_governance::FileLock;

#[test]
fn a_lock_excludes_others_until_it_is_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("run.lock");
    let held = FileLock::try_exclusive(&path).unwrap();
    assert!(held.is_some());
    assert!(FileLock::try_exclusive(&path).unwrap().is_none(), "two holders at once");
    drop(held);
    assert!(FileLock::try_exclusive(&path).unwrap().is_some(), "still held after drop");
}

#[test]
fn a_lock_that_cannot_be_checked_is_an_error_not_free() {
    let dir = tempfile::tempdir().unwrap();
    assert!(FileLock::try_exclusive(dir.path().join("missing").join("run.lock")).is_err());
}
