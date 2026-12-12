//! Phase 3 integration tests: 2-node in-process loopback pairing, Control stream chat,
//! single-use ticket enforcement, pairing rejection, and unknown-peer rejection
//! (SPEC §14, §15 GĐ 3).

use std::time::Duration;

use p2p_core::NodeEvent;
use p2p_core::error::{CoreError, NetError};
use p2p_core::identity::{InMemorySecretStore, LocalIdentity};
use p2p_core::net::endpoint::{EndpointConfig, P2pEndpoint};
use p2p_core::net::session::{SessionState, perform_outgoing_handshake};
use p2p_core::testing::TestNode;
use shared::hlc::Hlc;
use shared::ids::{new_msg_id, short_peer_id};
use shared::limits::PROTOCOL_VERSION;
use shared::ui_types::{PeerStatus, TicketOptions, TrustLevel};
use shared::wire::{ChatMsg, CloseCode, ControlMsg, Hello};

const TEST_TIMEOUT: Duration = Duration::from_secs(10);

#[tokio::test]
async fn pairing_and_two_way_chat_between_two_nodes_and_single_use_ticket() {
    let mut alice = TestNode::spawn("Alice").await.expect("spawn alice");
    let mut bob = TestNode::spawn("Bob").await.expect("spawn bob");

    let alice_id = alice.node.peer_id();
    let bob_id = bob.node.peer_id();

    // 1. Alice creates a one-time ticket (including direct loopback addr for offline test)
    let ticket_info = alice
        .node
        .create_ticket(TicketOptions {
            include_direct_addrs: true,
            expires_in_hours: 24,
        })
        .await
        .expect("create ticket");
    assert!(ticket_info.qr_svg.contains("<svg"));

    // 2. Bob initiates pairing using Alice's ticket
    let bob_node_for_pair = bob.node.clone();
    let ticket_str = ticket_info.ticket.clone();
    let bob_pair_task =
        tokio::spawn(async move { bob_node_for_pair.add_contact_from_ticket(&ticket_str).await });

    // 3. Alice receives PairingRequest event and accepts it
    let req = alice
        .wait_event(TEST_TIMEOUT, |ev| match ev {
            NodeEvent::PairingRequest(info) => Some(info),
            _ => None,
        })
        .await
        .expect("alice should receive PairingRequest");
    assert_eq!(req.display_name, "Bob");
    assert_eq!(req.short_id, short_peer_id(&bob_id));

    alice
        .node
        .respond_pairing(&req.request_id, true)
        .await
        .expect("alice accepts pairing");

    let bob_contact = bob_pair_task
        .await
        .expect("bob pair task join")
        .expect("bob pairing should succeed");
    assert_eq!(bob_contact.peer_id, alice_id);
    assert_eq!(bob_contact.display_name, "Alice");
    assert_eq!(bob_contact.trust, TrustLevel::Unverified);

    // Wait for both sides to report Ready status
    let alice_ready = alice
        .wait_event(TEST_TIMEOUT, |ev| match ev {
            NodeEvent::PeerStatusChanged {
                peer_id,
                status,
                state: SessionState::Ready,
            } if peer_id == bob_id => Some(status),
            _ => None,
        })
        .await
        .expect("alice should become Ready with bob");
    assert!(
        matches!(alice_ready, PeerStatus::Lan | PeerStatus::Direct),
        "expected direct/lan path, got {alice_ready:?}"
    );

    let bob_ready = bob
        .wait_event(TEST_TIMEOUT, |ev| match ev {
            NodeEvent::PeerStatusChanged {
                peer_id,
                status,
                state: SessionState::Ready,
            } if peer_id == alice_id => Some(status),
            _ => None,
        })
        .await
        .expect("bob should become Ready with alice");
    assert!(
        matches!(bob_ready, PeerStatus::Lan | PeerStatus::Direct),
        "expected direct/lan path, got {bob_ready:?}"
    );

    // Verify both address books and symmetric Safety Number
    let alice_contacts = alice.node.list_contacts().await.expect("alice contacts");
    assert_eq!(alice_contacts.len(), 1);
    assert_eq!(alice_contacts[0].peer_id, bob_id);

    let sn_alice = alice
        .node
        .get_safety_number(bob_id)
        .await
        .expect("alice safety number");
    let sn_bob = bob
        .node
        .get_safety_number(alice_id)
        .await
        .expect("bob safety number");
    assert_eq!(sn_alice.formatted, sn_bob.formatted);
    assert_eq!(sn_alice.qr_payload, sn_bob.qr_payload);

    // 4. Two-way chat over the established Control stream
    let msg_from_bob = ChatMsg {
        msg_id: new_msg_id(),
        seq: 1,
        hlc: Hlc::new(1_700_000_000_000, 0),
        body: "Chào Alice từ Bob!".to_owned(),
        reply_to: None,
    };
    bob.node
        .send_chat_raw(alice_id, msg_from_bob.clone())
        .await
        .expect("bob send chat");

    let got_at_alice = alice
        .wait_event(TEST_TIMEOUT, |ev| match ev {
            NodeEvent::ControlMessage {
                peer_id,
                msg: ControlMsg::Chat(c),
            } if peer_id == bob_id => Some(c),
            _ => None,
        })
        .await
        .expect("alice should receive bob's chat");
    assert_eq!(got_at_alice, msg_from_bob);

    let msg_from_alice = ChatMsg {
        msg_id: new_msg_id(),
        seq: 1,
        hlc: Hlc::new(1_700_000_000_050, 0),
        body: "Chào Bob! Kết nối P2P ổn định.".to_owned(),
        reply_to: Some(msg_from_bob.msg_id),
    };
    alice
        .node
        .send_chat_raw(bob_id, msg_from_alice.clone())
        .await
        .expect("alice send chat");

    let got_at_bob = bob
        .wait_event(TEST_TIMEOUT, |ev| match ev {
            NodeEvent::ControlMessage {
                peer_id,
                msg: ControlMsg::Chat(c),
            } if peer_id == alice_id => Some(c),
            _ => None,
        })
        .await
        .expect("bob should receive alice's chat");
    assert_eq!(got_at_bob, msg_from_alice);

    // 5. Single-use ticket enforcement: Charlie cannot reuse the consumed ticket
    let charlie = TestNode::spawn("Charlie").await.expect("spawn charlie");
    let reuse_err = charlie
        .node
        .add_contact_from_ticket(&ticket_info.ticket)
        .await
        .expect_err("reusing consumed ticket must fail");
    assert!(
        matches!(
            reuse_err,
            CoreError::Net(
                NetError::PairingRejected
                    | NetError::UnknownPeer
                    | NetError::Closed {
                        code: Some(CloseCode::UnknownPeer)
                    }
                    | NetError::StreamIo(_)
                    | NetError::UnexpectedEof
            )
        ),
        "unexpected error on ticket reuse: {reuse_err:?}"
    );

    charlie.node.shutdown().await;
    bob.node.shutdown().await;
    alice.node.shutdown().await;
}

#[tokio::test]
async fn unknown_peer_is_rejected_immediately_when_not_in_contacts() {
    let alice = TestNode::spawn("Alice").await.expect("spawn alice");
    let alice_addr = alice.node.endpoint_addr();

    // Stranger uses a raw P2pEndpoint (not paired with Alice) and tries a normal handshake.
    let stranger_store = InMemorySecretStore::new();
    let stranger_id = LocalIdentity::load_or_create(&stranger_store).expect("stranger id");
    let stranger_ep = P2pEndpoint::bind(&stranger_id, EndpointConfig::local_test())
        .await
        .expect("stranger bind");

    let conn = stranger_ep
        .connect(alice_addr)
        .await
        .expect("QUIC transport connects before app auth");

    let hello = Hello {
        version: PROTOCOL_VERSION,
        display_name: "Stranger".to_owned(),
        capabilities: 0,
    };
    let err = perform_outgoing_handshake(conn, hello)
        .await
        .expect_err("unknown peer handshake must be rejected");

    assert!(
        matches!(
            err,
            NetError::UnknownPeer
                | NetError::Closed {
                    code: Some(CloseCode::UnknownPeer)
                }
                | NetError::StreamIo(_)
                | NetError::UnexpectedEof
        ),
        "expected UnknownPeer close error, got {err:?}"
    );

    // Alice's contact list must remain empty
    assert!(
        alice
            .node
            .list_contacts()
            .await
            .expect("list contacts")
            .is_empty()
    );

    stranger_ep.close().await;
    alice.node.shutdown().await;
}

#[tokio::test]
async fn rejected_pairing_request_does_not_add_contact() {
    let mut alice = TestNode::spawn("Alice").await.expect("spawn alice");
    let bob = TestNode::spawn("Bob").await.expect("spawn bob");

    let ticket = alice
        .node
        .create_ticket(TicketOptions {
            include_direct_addrs: true,
            expires_in_hours: 1,
        })
        .await
        .expect("create ticket");

    let bob_node = bob.node.clone();
    let ticket_str = ticket.ticket.clone();
    let pair_task =
        tokio::spawn(async move { bob_node.add_contact_from_ticket(&ticket_str).await });

    let req = alice
        .wait_event(TEST_TIMEOUT, |ev| match ev {
            NodeEvent::PairingRequest(info) => Some(info),
            _ => None,
        })
        .await
        .expect("alice receives pairing request");

    // Alice explicitly rejects the pairing request
    alice
        .node
        .respond_pairing(&req.request_id, false)
        .await
        .expect("reject pairing");

    let res = pair_task.await.expect("join pair task");
    assert!(
        matches!(res, Err(CoreError::Net(NetError::PairingRejected))),
        "expected PairingRejected, got {res:?}"
    );

    assert!(
        alice
            .node
            .list_contacts()
            .await
            .expect("alice contacts")
            .is_empty()
    );
    assert!(
        bob.node
            .list_contacts()
            .await
            .expect("bob contacts")
            .is_empty()
    );

    bob.node.shutdown().await;
    alice.node.shutdown().await;
}

#[tokio::test]
async fn lan_nearby_one_click_pairing_works_and_respects_toggle() {
    let mut alice = TestNode::spawn("Alice-LAN").await.expect("spawn alice");
    let bob = TestNode::spawn("Bob-LAN").await.expect("spawn bob");

    let alice_id = alice.node.peer_id();
    let bob_id = bob.node.peer_id();

    // Seed LAN discovery hint (simulates mDNS discovery on local LAN).
    bob.node
        .register_nearby_peer_hint(alice_id, "Alice-LAN".to_owned(), alice.node.endpoint_addr())
        .await;
    alice
        .node
        .register_nearby_peer_hint(bob_id, "Bob-LAN".to_owned(), bob.node.endpoint_addr())
        .await;

    let nearby = bob.node.list_nearby_peers().await.expect("list nearby");
    assert_eq!(nearby.len(), 1);
    assert_eq!(nearby[0].display_name, "Alice-LAN");

    // 1. When Alice disables LAN Nearby, ticketless pairing must be rejected.
    alice.node.set_lan_nearby_enabled(false).await;
    assert!(
        alice
            .node
            .list_nearby_peers()
            .await
            .expect("list nearby off")
            .is_empty()
    );
    let rejected = bob.node.pair_nearby_peer(alice_id).await;
    assert!(
        rejected.is_err(),
        "ticketless LAN pairing must fail when receiver disabled LAN Nearby"
    );

    // 2. Re-enable LAN Nearby on Alice: 1-click pairing without ticket succeeds on approval.
    alice.node.set_lan_nearby_enabled(true).await;
    let bob_node = bob.node.clone();
    let pair_task = tokio::spawn(async move { bob_node.pair_nearby_peer(alice_id).await });

    let req = alice
        .wait_event(TEST_TIMEOUT, |ev| match ev {
            NodeEvent::PairingRequest(info) => Some(info),
            _ => None,
        })
        .await
        .expect("alice receives LAN nearby pairing request");
    assert_eq!(req.display_name, "Bob-LAN");

    alice
        .node
        .respond_pairing(&req.request_id, true)
        .await
        .expect("alice accepts LAN nearby pairing");

    let contact = pair_task
        .await
        .expect("join pair task")
        .expect("LAN nearby pairing succeeds");
    assert_eq!(contact.peer_id, alice_id);
    assert_eq!(contact.trust, shared::ui_types::TrustLevel::Unverified);

    // After pairing, Alice is no longer listed in Bob's "Nearby (LAN)" unpaired list,
    // and both sides compute identical Safety Numbers for verification.
    assert!(
        bob.node
            .list_nearby_peers()
            .await
            .expect("nearby after pair")
            .is_empty()
    );
    let sn_a = alice.node.get_safety_number(bob_id).await.expect("sn a");
    let sn_b = bob.node.get_safety_number(alice_id).await.expect("sn b");
    assert_eq!(sn_a.formatted, sn_b.formatted);

    bob.node.shutdown().await;
    alice.node.shutdown().await;
}
