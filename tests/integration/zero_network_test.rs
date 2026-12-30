use std::collections::BTreeSet;

const BANNED_NETWORK_CRATES: &[&str] = &[
    "reqwest",
    "hyper",
    "hyper-util",
    "ureq",
    "surf",
    "isahc",
    "curl",
    "curl-sys",
    "attohttpc",
    "minreq",
    "h2",
    "h3",
    "quinn",
    "rustls",
    "native-tls",
    "openssl",
    "openssl-sys",
    "tungstenite",
    "tokio-tungstenite",
    "axum",
    "actix-web",
    "warp",
    "tide",
    "tonic",
    "grpcio",
    "trust-dns-resolver",
    "hickory-resolver",
    "socket2",
    "async-std",
    "smol",
    "sigstore",
];

#[test]
fn test_cargo_lock_contains_zero_third_party_http_or_socket_crates() {
    let lock = include_str!("../../Cargo.lock");
    let mut found = BTreeSet::new();
    for line in lock.lines() {
        if let Some(rest) = line.strip_prefix("name = \"") {
            if let Some(name) = rest.strip_suffix('"') {
                if BANNED_NETWORK_CRATES.contains(&name) {
                    found.insert(name.to_string());
                }
            }
        }
    }
    assert!(
        found.is_empty(),
        "Zero-network invariant violated! Found banned crate(s) in Cargo.lock: {found:?}"
    );
}
