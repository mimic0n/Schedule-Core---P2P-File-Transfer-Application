//! Integration tests for `src-tauri` IPC command handlers, event types,
//! and security configuration (SPEC §9.6, §11.1–§11.3, §15 Phase 6).

use std::time::Duration;

use p2p_core::identity::{InMemorySecretStore, LocalIdentity, load_or_create_db_key};
use p2p_core::net::endpoint::EndpointConfig;
use p2p_core::store::Store;
use p2p_core::{Node, NodeConfig, NodeEvent};
use rustp2p_desktop_lib::commands::{
    add_contact_from_ticket_impl, cancel_transfer_impl, create_ticket_impl, get_identity_impl,
    get_safety_number_impl, get_settings_impl, list_contacts_impl, list_messages_impl,
    list_transfers_impl, mark_read_impl, offer_file_impl, pause_transfer_impl, remove_contact_impl,
    respond_pairing_impl, send_message_impl, set_contact_trust_impl, set_display_name_impl,
    update_settings_impl,
};
use rustp2p_desktop_lib::state::AppState;
use shared::ui_types::{
    ErrorCode, Language, PeerStatus, Settings, TicketOptions, TransferFilter, TransferState,
    TrustLevel,
};
use tokio::sync::mpsc;

async fn spawn_test_state(name: &str) -> (AppState, mpsc::Receiver<NodeEvent>) {
    let secrets = InMemorySecretStore::new();
    let identity = LocalIdentity::load_or_create(&secrets).expect("create identity");
    let db_key = load_or_create_db_key(&secrets).expect("create db key");
    let store = Store::open_in_memory(&db_key).await.expect("open store");
    let (node, rx) = Node::start(
        identity,
        store,
        NodeConfig {
            display_name: name.to_owned(),
            endpoint: EndpointConfig::local_test(),
        },
    )
    .await
    .expect("start local test node");
    (AppState::new(node), rx)
}

#[tokio::test]
async fn identity_ticket_and_settings_commands_return_expected_types() {
    let (state, _rx) = spawn_test_state("Alice").await;

    let id = get_identity_impl(&state).await.expect("get_identity");
    assert_eq!(id.display_name, "Alice");
    assert_eq!(id.peer_id.len(), 64);

    set_display_name_impl(&state, "Alice Updated".to_owned())
        .await
        .expect("set_display_name");
    let id2 = get_identity_impl(&state).await.expect("get_identity 2");
    assert_eq!(id2.display_name, "Alice Updated");

    // Empty display name rejected with stable ErrorCode::InvalidInput.
    let err = set_display_name_impl(&state, "   ".to_owned())
        .await
        .expect_err("empty name must fail");
    assert_eq!(err.code, ErrorCode::InvalidInput);

    // Ticket generation returns ticket string + SVG QR.
    let ticket = create_ticket_impl(&state, TicketOptions::default())
        .await
        .expect("create_ticket");
    assert!(ticket.ticket.starts_with("rp2p1"));
    assert!(ticket.qr_svg.contains("<svg"));
    assert!(ticket.expires_at_ms > 0);

    // Settings load, validate, and persist.
    let default_settings = get_settings_impl(&state).await.expect("get_settings");
    assert_eq!(default_settings.language, Language::System);
    assert_eq!(default_settings.auto_accept_max_bytes, 0);

    let mut updated = default_settings.clone();
    updated.language = Language::Vi;
    updated.mdns_enabled = false;
    updated.max_concurrent_transfers = 5;
    update_settings_impl(&state, updated.clone())
        .await
        .expect("update_settings");
    let reloaded = get_settings_impl(&state).await.expect("reload settings");
    assert_eq!(reloaded, updated);

    // Invalid settings rejected.
    let bad = Settings {
        max_concurrent_transfers: 0,
        ..Settings::default()
    };
    let err = update_settings_impl(&state, bad)
        .await
        .expect_err("0 concurrent transfers must fail");
    assert_eq!(err.code, ErrorCode::InvalidInput);

    let bad_relay = Settings {
        custom_relay_url: Some("not a valid url".to_owned()),
        ..Settings::default()
    };
    let err = update_settings_impl(&state, bad_relay)
        .await
        .expect_err("invalid relay URL must fail");
    assert_eq!(err.code, ErrorCode::InvalidInput);

    state.shutdown_once().await;
}

#[tokio::test]
async fn pairing_chat_trust_and_file_commands_end_to_end() {
    let (alice, mut alice_rx) = spawn_test_state("Alice").await;
    let (bob, mut bob_rx) = spawn_test_state("Bob").await;

    let alice_id = get_identity_impl(&alice).await.expect("alice id");
    let bob_id = get_identity_impl(&bob).await.expect("bob id");

    // Alice creates a ticket with direct addresses (loopback test without relays).
    let ticket = create_ticket_impl(
        &alice,
        TicketOptions {
            include_direct_addrs: true,
            expires_in_hours: 1,
        },
    )
    .await
    .expect("create ticket");

    // Alice auto-approves the incoming pairing request.
    let alice_clone = alice.clone();
    let approve_task = tokio::spawn(async move {
        while let Some(ev) = alice_rx.recv().await {
            if let NodeEvent::PairingRequest(req) = ev {
                respond_pairing_impl(&alice_clone, req.request_id, true)
                    .await
                    .expect("approve pairing");
                break;
            }
        }
        alice_rx
    });

    let added = add_contact_from_ticket_impl(&bob, ticket.ticket)
        .await
        .expect("bob pairs with alice");
    assert_eq!(added.peer_id, alice_id.peer_id);
    assert_eq!(added.trust, TrustLevel::Unverified);

    let alice_rx = tokio::time::timeout(Duration::from_secs(10), approve_task)
        .await
        .expect("approve timeout")
        .expect("approve join");

    // Both nodes compute the exact same Safety Number.
    let sn_a = get_safety_number_impl(&alice, bob_id.peer_id.clone())
        .await
        .expect("alice safety number");
    let sn_b = get_safety_number_impl(&bob, alice_id.peer_id.clone())
        .await
        .expect("bob safety number");
    assert_eq!(sn_a.formatted, sn_b.formatted);
    assert!(sn_a.qr_svg.contains("<svg"));

    // Mark Bob as Verified on Alice.
    assert!(
        set_contact_trust_impl(&alice, bob_id.peer_id.clone(), true)
            .await
            .expect("set trust")
    );
    let contacts = list_contacts_impl(&alice).await.expect("list contacts");
    assert_eq!(contacts.len(), 1);
    assert_eq!(contacts[0].trust, TrustLevel::Verified);

    // Alice sends a chat message to Bob.
    let msg_id = send_message_impl(
        &alice,
        bob_id.peer_id.clone(),
        "Xin chào từ Phase 6!".to_owned(),
        None,
    )
    .await
    .expect("send message");
    assert_eq!(msg_id.len(), 32);

    // Wait for Bob to receive the message.
    tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(ev) = bob_rx.recv().await {
            if let NodeEvent::MessageReceived(_) = ev {
                break;
            }
        }
    })
    .await
    .expect("bob receives message");

    // Bob sees unread_count == 1, lists messages, marks read, then unread_count == 0.
    let bob_contacts = list_contacts_impl(&bob).await.expect("bob contacts");
    assert_eq!(bob_contacts.len(), 1);
    assert_eq!(bob_contacts[0].unread_count, 1);

    let msgs = list_messages_impl(&bob, alice_id.peer_id.clone(), None, 50)
        .await
        .expect("list messages");
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].msg_id, msg_id);
    assert_eq!(msgs[0].body, "Xin chào từ Phase 6!");

    let marked = mark_read_impl(&bob, alice_id.peer_id.clone(), msg_id)
        .await
        .expect("mark read");
    assert_eq!(marked, 1);

    let bob_contacts_after = list_contacts_impl(&bob).await.expect("bob contacts after");
    assert_eq!(bob_contacts_after[0].unread_count, 0);

    // File path validation: missing file and directory are rejected at backend.
    let missing_err = offer_file_impl(
        &alice,
        bob_id.peer_id.clone(),
        "nonexistent-phase6-file.bin".to_owned(),
    )
    .await
    .expect_err("missing file must fail");
    assert_eq!(missing_err.code, ErrorCode::FileNotFound);

    let tmp_dir = tempfile::tempdir().expect("tempdir");
    let dir_err = offer_file_impl(
        &alice,
        bob_id.peer_id.clone(),
        tmp_dir.path().to_string_lossy().into_owned(),
    )
    .await
    .expect_err("directory must fail");
    assert_eq!(dir_err.code, ErrorCode::InvalidInput);

    // Offer a valid regular file, list it with filter, pause, and cancel.
    let sample_file = tmp_dir.path().join("report.txt");
    std::fs::write(&sample_file, b"hello rustp2p phase 6").expect("write sample file");

    let tid = offer_file_impl(
        &alice,
        bob_id.peer_id.clone(),
        sample_file.to_string_lossy().into_owned(),
    )
    .await
    .expect("offer file");
    assert_eq!(tid.len(), 32);

    let active_list = list_transfers_impl(
        &alice,
        Some(TransferFilter {
            peer_id: Some(bob_id.peer_id.clone()),
            active_only: Some(true),
            state: None,
        }),
    )
    .await
    .expect("list active transfers");
    assert_eq!(active_list.len(), 1);
    assert_eq!(active_list[0].transfer_id, tid);
    assert_eq!(active_list[0].file_name, "report.txt");

    pause_transfer_impl(&alice, tid.clone())
        .await
        .expect("pause transfer");
    let paused_list = list_transfers_impl(
        &alice,
        Some(TransferFilter {
            peer_id: None,
            active_only: None,
            state: Some(TransferState::Paused),
        }),
    )
    .await
    .expect("list paused transfers");
    assert_eq!(paused_list.len(), 1);

    cancel_transfer_impl(&alice, tid)
        .await
        .expect("cancel transfer");
    let still_active = list_transfers_impl(
        &alice,
        Some(TransferFilter {
            peer_id: None,
            active_only: Some(true),
            state: None,
        }),
    )
    .await
    .expect("list active after cancel");
    assert!(still_active.is_empty());

    // Remove contact clears peer status.
    alice
        .set_peer_status(bob.node().peer_id(), PeerStatus::Lan)
        .await;
    assert!(
        remove_contact_impl(&alice, bob_id.peer_id)
            .await
            .expect("remove contact")
    );
    assert_eq!(
        alice.peer_status(&bob.node().peer_id()).await,
        PeerStatus::Offline
    );

    drop(alice_rx);
    alice.shutdown_once().await;
    bob.shutdown_once().await;
}

#[test]
fn tauri_config_and_capabilities_enforce_strict_security_policy() {
    let conf_raw = include_str!("../tauri.conf.json");
    let conf: serde_json::Value = serde_json::from_str(conf_raw).expect("parse tauri.conf.json");

    assert_eq!(
        conf["app"]["withGlobalTauri"],
        serde_json::Value::Bool(true)
    );
    let csp = conf["app"]["security"]["csp"]
        .as_str()
        .expect("CSP string must be set");
    assert!(csp.contains("default-src 'self'"));
    assert!(csp.contains("connect-src 'self'"));
    assert!(!csp.contains('*'));
    assert!(!csp.contains("script-src 'self' 'unsafe-inline'"));

    assert_eq!(
        conf["bundle"]["createUpdaterArtifacts"],
        serde_json::Value::Bool(true)
    );
    let endpoints = conf["plugins"]["updater"]["endpoints"]
        .as_array()
        .expect("updater endpoints array");
    assert!(!endpoints.is_empty());
    for ep in endpoints {
        let url = ep.as_str().expect("endpoint string");
        assert!(
            url.starts_with("https://"),
            "updater endpoint must use HTTPS (SPEC §19.2): {url}"
        );
    }

    let cap_raw = include_str!("../capabilities/default.json");
    let cap: serde_json::Value =
        serde_json::from_str(cap_raw).expect("parse capabilities/default.json");
    let perms = cap["permissions"].as_array().expect("permissions array");
    let perm_strs: Vec<&str> = perms.iter().filter_map(|v| v.as_str()).collect();
    assert!(perm_strs.contains(&"core:default"));
    assert!(perm_strs.contains(&"dialog:allow-open"));
    assert!(perm_strs.contains(&"notification:default"));
    assert!(perm_strs.contains(&"updater:default"));
    assert!(perm_strs.contains(&"process:allow-restart"));
    assert!(
        !perm_strs.iter().any(|p| p.starts_with("fs:")),
        "webview must not be granted arbitrary filesystem permissions (SPEC §9.6)"
    );
}
