use super::*;
use std::{fs as std_fs, os::unix::fs::PermissionsExt};

#[test]
fn setup_layer_uses_the_prepared_bundle_file_modes() {
    let bundle = tempfile::tempdir().unwrap();
    let layer = bundle.path().join(LAYER);
    let parent = layer.parent().unwrap();
    std_fs::create_dir_all(parent).unwrap();
    std_fs::set_permissions(parent, std_fs::Permissions::from_mode(0o755)).unwrap();
    let bytes = b"services: {}\n";
    std_fs::write(&layer, bytes).unwrap();
    std_fs::set_permissions(&layer, std_fs::Permissions::from_mode(0o644)).unwrap();

    let mut files = Vec::new();
    include_setup_layer(&mut files, bundle.path()).unwrap();
    include_setup_layer(&mut files, bundle.path()).unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].path, layer);
    assert_eq!(files[0].sha256, hash(bytes));
}

#[test]
fn apply_output_guard_refuses_unexpected_files_and_an_empty_replacement() {
    let installation = tempfile::tempdir().unwrap();
    std_fs::set_permissions(installation.path(), std_fs::Permissions::from_mode(0o700)).unwrap();
    let path = installation.path().join(OUTPUT);
    std_fs::create_dir(&path).unwrap();
    std_fs::set_permissions(&path, std_fs::Permissions::from_mode(0o700)).unwrap();
    let output = SetupOutput::open(installation.path(), true, None).unwrap();
    output.recheck(false).unwrap();

    let unexpected = path.join("unexpected.json");
    std_fs::write(&unexpected, b"unexpected output").unwrap();
    std_fs::set_permissions(&unexpected, std_fs::Permissions::from_mode(0o600)).unwrap();
    assert!(output.recheck(false).is_err());
    assert!(SetupOutput::open(installation.path(), true, None).is_err());
    std_fs::remove_file(unexpected).unwrap();
    output.recheck(false).unwrap();

    std_fs::rename(&path, installation.path().join("original-output")).unwrap();
    std_fs::create_dir(&path).unwrap();
    std_fs::set_permissions(&path, std_fs::Permissions::from_mode(0o700)).unwrap();
    // The replacement is independently valid and empty, but it cannot inherit
    // the descriptor held by the operation already admitted above.
    SetupOutput::open(installation.path(), true, None).unwrap();
    assert!(output.recheck(false).is_err());
}

#[test]
fn rollback_output_guard_preserves_exact_applied_outputs_before_first_start() {
    let installation = tempfile::tempdir().unwrap();
    std_fs::set_permissions(installation.path(), std_fs::Permissions::from_mode(0o700)).unwrap();
    let path = installation.path().join(OUTPUT);
    std_fs::create_dir(&path).unwrap();
    std_fs::set_permissions(&path, std_fs::Permissions::from_mode(0o700)).unwrap();
    let applied = [b"original-organization".to_vec(), b"original-flow".to_vec()];
    for (name, bytes) in ["organization-applied.json", "flow-applied.json"]
        .into_iter()
        .zip(&applied)
    {
        let file = path.join(name);
        std_fs::write(&file, bytes).unwrap();
        std_fs::set_permissions(&file, std_fs::Permissions::from_mode(0o600)).unwrap();
    }
    let output = SetupOutput::open(installation.path(), false, Some(&applied)).unwrap();
    output.recheck(false).unwrap();

    let organization = path.join("organization-applied.json");
    std_fs::write(&organization, b"modified-organization").unwrap();
    assert!(output.recheck(false).is_err());
    std_fs::write(&organization, &applied[0]).unwrap();
    output.recheck(false).unwrap();

    let premature = path.join("organization-rolled-back.json");
    std_fs::write(&premature, b"unqualified rollback output").unwrap();
    std_fs::set_permissions(&premature, std_fs::Permissions::from_mode(0o600)).unwrap();
    assert!(output.recheck(false).is_err());
    assert!(SetupOutput::open(installation.path(), false, Some(&applied)).is_err());
}
