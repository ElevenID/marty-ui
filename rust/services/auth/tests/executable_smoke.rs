use std::process::Stdio;

#[test]
fn oidc_preflight_validates_provider_configuration_before_full_service_startup() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_marty-auth"))
        .arg("oidc-preflight")
        .env_clear()
        .env("OIDC_PROVIDER_MODE", "external")
        .env("OIDC_CLIENT_ID", "synthetic-client")
        .env("OIDC_TOKEN_ENDPOINT_AUTH_METHOD", "none")
        .env("OIDC_ISSUER_URL", "http://identity.example")
        .env("OIDC_CLIENT_SECRET", "synthetic-not-to-be-printed")
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("External OIDC URLs require HTTPS"));
    assert!(!stderr.contains("DATABASE_URL"));
    assert!(!stderr.contains("synthetic-not-to-be-printed"));
    assert!(output.stdout.is_empty());
}

#[test]
fn executable_fails_closed_before_startup_when_required_configuration_is_missing() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_marty-auth"))
        .env_clear()
        .env("ENVIRONMENT", "beta")
        .env_remove("KEYCLOAK_REALM")
        .env_remove("DATABASE_URL")
        .env_remove("REDIS_URL")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("run Auth executable");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("KEYCLOAK_REALM is required"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn container_entrypoint_dispatches_auth_only_to_the_native_binary() {
    let entrypoint = include_str!("../../../../services/entrypoint.sh");
    let dispatch = r#"if [ "$MODULE_NAME" = "auth" ]; then"#;
    let start = entrypoint.find(dispatch).expect("Auth dispatch exists");
    let block = &entrypoint[start..];
    let end = block.find("\nfi").expect("Auth dispatch terminates");
    let block = &block[..end];
    assert!(block.contains("exec /usr/local/bin/marty-auth"));
    assert!(!block.contains("python"));
}

#[test]
fn service_image_builds_and_installs_the_native_auth_executable() {
    let dockerfile = include_str!("../../../../services/Dockerfile");
    let build_script = include_str!("../../../../scripts/build-rust-service-binaries.sh");
    let (before_primary, primary) = build_script
        .split_once(r#"if [ "$mode" = default ] || [ "$mode" = primary ]; then"#)
        .expect("Primary binary build is selected explicitly");
    let (_, selectors) = before_primary
        .split_once("build_primary() {")
        .expect("Primary library and binary builds share package selectors");
    let selectors: Vec<_> = selectors
        .split_once("\n}")
        .expect("Shared package selector function is complete")
        .0
        .split_ascii_whitespace()
        .collect();
    assert!(selectors
        .windows(2)
        .any(|pair| pair == ["-p", "marty-auth"]));
    let primary: Vec<_> = primary
        .split_once("\nfi")
        .expect("Primary binary build block is complete")
        .0
        .split_ascii_whitespace()
        .collect();
    assert!(primary
        .windows(2)
        .any(|pair| pair == ["--bin", "marty-auth"]));
    assert!(dockerfile.contains(
        "COPY --from=rust-service-builder /build/rust/target/release/marty-auth /usr/local/bin/marty-auth"
    ));
}
