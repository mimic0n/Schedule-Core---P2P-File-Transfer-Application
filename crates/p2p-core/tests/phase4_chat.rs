//! Phase 4 integration tests: offline-to-online outbox delivery, idempotent deduplication
//! with Ack re-send, HLC drift clamping & deterministic ordering, and Ack::Read
//! (SPEC §8.1–§8.3, §14, §15 GĐ 4).

use std::collections::HashSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use p2p_core::identity::{InMemorySecretStore, LocalIdentity};
use p2p_core::net::endpoint::EndpointConfig;
use p2p_core::net::session::SessionState;
use p2p_core::store::{ContactRecord, Store};
use p2p_core::testing::TestNode;
use p2p_core::{Node, NodeConfig, NodeEvent};
use shared::hlc::Hlc;
use shared::ids::{MsgId, new_msg_id};
use shared::limits::MAX_HLC_DRIFT_MS;
use shared::ui_types::{MessageStatus, TicketOptions, TrustLevel};
use shared::wire::{Ack, AckKind, ChatMsg, ControlMsg};
use zeroize::Zeroizing;

const TEST_TIMEOUT: Duration = Duration::from_secs(10);

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

async fn pair_nodes(alice: &mut TestNode, bob: &mut TestNode) {
    let alice_id = alice.node.peer_id();
    let bob_id = bob.node.peer_id();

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

    alice
        .node
        .respond_pairing(&req.request_id, true)
        .await
        .expect("alice accepts pairing");

    pair_task
        .await
        .expect("pair task join")
        .expect("pairing succeeds");

    alice
        .wait_event(TEST_TIMEOUT, |ev| match ev {
            NodeEvent::PeerStatusChanged {
                peer_id,
                state: SessionState::Ready,
                ..
            } if peer_id == bob_id => Some(()),
            _ => None,
        })
        .await
        .expect("alice Ready");

    bob.wait_event(TEST_TIMEOUT, |ev| match ev {
        NodeEvent::PeerStatusChanged {
            peer_id,
            state: SessionState::Ready,
            ..
        } if peer_id == alice_id => Some(()),
        _ => None,
    })
    .await
    .expect("bob Ready");
}

#[tokio::test]
async fn offline_to_online_outbox_delivers_5_messages_in_order_and_marks_delivered() {
    // Set up persistent identities and stores for already-paired peers Alice and Bob.
    let alice_secrets = InMemorySecretStore::new();
    let bob_secrets = InMemorySecretStore::new();
    let alice_identity = LocalIdentity::load_or_create(&alice_secrets).expect("alice id");
    let bob_identity = LocalIdentity::load_or_create(&bob_secrets).expect("bob id");
    let alice_id = alice_identity.peer_id();
    let bob_id = bob_identity.peer_id();

    let alice_store = Store::open_in_memory(&Zeroizing::new([0x11; 32]))
        .await
        .expect("alice store");
    let bob_store = Store::open_in_memory(&Zeroizing::new([0x22; 32]))
        .await
        .expect("bob store");

    let t0 = now_ms();
    alice_store
        .upsert_contact(ContactRecord {
            peer_id: bob_id,
            display_name: "Bob".to_owned(),
            trust: TrustLevel::Verified,
            auto_accept_files: false,
            created_at_ms: t0,
            last_seen_ms: None,
        })
        .await
        .expect("alice adds bob");
    bob_store
        .upsert_contact(ContactRecord {
            peer_id: alice_id,
            display_name: "Alice".to_owned(),
            trust: TrustLevel::Verified,
            auto_accept_files: false,
            created_at_ms: t0,
            last_seen_ms: None,
        })
        .await
        .expect("bob adds alice");

    // 1. Start ONLY Alice (Bob is offline).
    let (alice_node, mut alice_events) = Node::start(
        alice_identity,
        alice_store.clone(),
        NodeConfig {
            display_name: "Alice".to_owned(),
            endpoint: EndpointConfig::local_test(),
        },
    )
    .await
    .expect("start alice");

    // 2. Alice queues 5 messages while Bob is offline.
    let mut sent_ids = Vec::new();
    for i in 1..=5 {
        let id = alice_node
            .send_message(bob_id, format!("offline-msg-{i}"), None)
            .await
            .expect("queue offline message");
        sent_ids.push(id);
    }

    // All 5 must already be persisted in SQLite as Pending and queued in outbox.
    let queued = alice_node
        .list_messages(bob_id, None, 20)
        .await
        .expect("list queued");
    assert_eq!(queued.len(), 5);
    assert!(queued.iter().all(|m| m.status == MessageStatus::Pending));
    assert_eq!(
        alice_store
            .list_due_outbox(bob_id, i64::MAX as u64)
            .await
            .expect("due outbox")
            .len(),
        5
    );

    // 3. Now Bob comes online and Alice connects to Bob.
    let (bob_node, bob_events) = Node::start(
        bob_identity,
        bob_store.clone(),
        NodeConfig {
            display_name: "Bob".to_owned(),
            endpoint: EndpointConfig::local_test(),
        },
    )
    .await
    .expect("start bob");
    let mut bob = TestNode {
        node: bob_node,
        events: bob_events,
    };

    alice_node
        .connect_peer(bob.node.endpoint_addr())
        .await
        .expect("alice connects to bob");

    // 4. Bob receives all 5 messages exactly once in exact order.
    let mut received_bodies = Vec::new();
    for _ in 0..5 {
        let rec = bob
            .wait_event(TEST_TIMEOUT, |ev| match ev {
                NodeEvent::MessageReceived(r) if r.peer_id == alice_id => Some(r),
                _ => None,
            })
            .await
            .expect("bob should receive queued message");
        received_bodies.push(rec.body);
    }
    assert_eq!(
        received_bodies,
        vec![
            "offline-msg-1",
            "offline-msg-2",
            "offline-msg-3",
            "offline-msg-4",
            "offline-msg-5",
        ]
    );

    // 5. Alice receives Ack::Delivered for all 5 messages and drains her outbox completely.
    let mut delivered: HashSet<MsgId> = HashSet::new();
    let deadline = tokio::time::Instant::now() + TEST_TIMEOUT;
    while delivered.len() < 5 {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!rem.is_zero(), "timed out waiting for 5 Delivered Acks");
        if let Ok(Some(NodeEvent::MessageStatusChanged {
            peer_id,
            msg_id,
            status: MessageStatus::Delivered,
        })) = tokio::time::timeout(rem, alice_events.recv()).await
            && peer_id == bob_id
        {
            delivered.insert(msg_id);
        }
    }
    for id in &sent_ids {
        assert!(delivered.contains(id));
    }

    let alice_final = alice_node
        .list_messages(bob_id, None, 20)
        .await
        .expect("alice final list");
    assert!(
        alice_final
            .iter()
            .all(|m| m.status == MessageStatus::Delivered)
    );
    assert!(
        alice_store
            .list_due_outbox(bob_id, i64::MAX as u64)
            .await
            .expect("outbox empty")
            .is_empty()
    );

    bob.node.shutdown().await;
    alice_node.shutdown().await;
}

#[tokio::test]
async fn duplicate_message_does_not_create_duplicate_and_still_sends_ack() {
    let mut alice = TestNode::spawn("Alice").await.expect("spawn alice");
    let mut bob = TestNode::spawn("Bob").await.expect("spawn bob");
    pair_nodes(&mut alice, &mut bob).await;

    let alice_id = alice.node.peer_id();
    let bob_id = bob.node.peer_id();

    let msg_id = alice
        .node
        .send_message(bob_id, "hello once".to_owned(), None)
        .await
        .expect("send message");

    let first = bob
        .wait_event(TEST_TIMEOUT, |ev| match ev {
            NodeEvent::MessageReceived(r) if r.msg_id == msg_id => Some(r),
            _ => None,
        })
        .await
        .expect("bob receives first copy");

    alice
        .wait_event(TEST_TIMEOUT, |ev| match ev {
            NodeEvent::MessageStatusChanged {
                msg_id: id,
                status: MessageStatus::Delivered,
                ..
            } if id == msg_id => Some(()),
            _ => None,
        })
        .await
        .expect("alice gets first Delivered Ack");

    // Re-send the exact same ChatMsg over the wire (simulating duplicate delivery).
    alice
        .node
        .send_chat_raw(
            bob_id,
            ChatMsg {
                msg_id,
                seq: first.seq,
                hlc: first.hlc,
                body: "hello once".to_owned(),
                reply_to: None,
            },
        )
        .await
        .expect("resend duplicate");

    // Alice MUST still receive an Ack::Delivered for the duplicate (SPEC §8.2).
    let re_ack = alice
        .wait_event(TEST_TIMEOUT, |ev| match ev {
            NodeEvent::ControlMessage {
                peer_id,
                msg:
                    ControlMsg::Ack(Ack {
                        msg_id: id,
                        kind: AckKind::Delivered,
                    }),
            } if peer_id == bob_id && id == msg_id => Some(()),
            _ => None,
        })
        .await;
    assert!(re_ack.is_some(), "bob must re-ack duplicate message");

    // Bob must NOT emit a second MessageReceived and must still store only 1 copy.
    let extra_msg = bob
        .wait_event(Duration::from_millis(200), |ev| match ev {
            NodeEvent::MessageReceived(r) if r.msg_id == msg_id => Some(r),
            _ => None,
        })
        .await;
    assert!(
        extra_msg.is_none(),
        "duplicate must not emit second MessageReceived"
    );

    let bob_msgs = bob
        .node
        .list_messages(alice_id, None, 20)
        .await
        .expect("bob list");
    assert_eq!(bob_msgs.len(), 1);

    bob.node.shutdown().await;
    alice.node.shutdown().await;
}

#[tokio::test]
async fn hlc_drift_clamping_ordering_and_read_ack() {
    let mut alice = TestNode::spawn("Alice").await.expect("spawn alice");
    let mut bob = TestNode::spawn("Bob").await.expect("spawn bob");
    pair_nodes(&mut alice, &mut bob).await;

    let alice_id = alice.node.peer_id();
    let bob_id = bob.node.peer_id();

    // Bob injects a message with a far-future HLC (+1 hour beyond local clock).
    let before_now = now_ms();
    let spoofed_id = new_msg_id();
    let far_future_hlc = Hlc::new(before_now + MAX_HLC_DRIFT_MS + 3_600_000, 99);
    bob.node
        .send_chat_raw(
            alice_id,
            ChatMsg {
                msg_id: spoofed_id,
                seq: 1,
                hlc: far_future_hlc,
                body: "spoofed future".to_owned(),
                reply_to: None,
            },
        )
        .await
        .expect("bob sends spoofed hlc");

    let rec_at_alice = alice
        .wait_event(TEST_TIMEOUT, |ev| match ev {
            NodeEvent::MessageReceived(r) if r.msg_id == spoofed_id => Some(r),
            _ => None,
        })
        .await
        .expect("alice receives bob message");

    // Alice must clamp Bob's HLC within now + MAX_HLC_DRIFT_MS (+ small test slack).
    let after_now = now_ms();
    assert!(
        rec_at_alice.hlc.wall_ms <= after_now + MAX_HLC_DRIFT_MS,
        "remote HLC must be clamped: {:?}",
        rec_at_alice.hlc
    );

    // Alice's reply must have strictly greater HLC and sort AFTER Bob's spoofed message.
    let reply_id = alice
        .node
        .send_message(bob_id, "alice reply".to_owned(), Some(spoofed_id))
        .await
        .expect("alice replies");

    let alice_history = alice
        .node
        .list_messages(bob_id, None, 20)
        .await
        .expect("alice list");
    assert_eq!(alice_history.len(), 2);
    assert_eq!(alice_history[0].msg_id, spoofed_id);
    assert_eq!(alice_history[1].msg_id, reply_id);
    assert!(alice_history[0].hlc < alice_history[1].hlc);

    // Bob receives Alice's reply, then Bob marks it as Read -> Alice receives Ack::Read.
    bob.wait_event(TEST_TIMEOUT, |ev| match ev {
        NodeEvent::MessageReceived(r) if r.msg_id == reply_id => Some(()),
        _ => None,
    })
    .await
    .expect("bob receives alice reply");

    let marked = bob
        .node
        .mark_read(alice_id, reply_id)
        .await
        .expect("bob marks read");
    assert_eq!(marked, 1);

    alice
        .wait_event(TEST_TIMEOUT, |ev| match ev {
            NodeEvent::MessageStatusChanged {
                peer_id,
                msg_id,
                status: MessageStatus::Read,
            } if peer_id == bob_id && msg_id == reply_id => Some(()),
            _ => None,
        })
        .await
        .expect("alice receives Read Ack");

    let updated = alice
        .node
        .store()
        .get_message(bob_id, reply_id)
        .await
        .expect("get msg")
        .expect("msg exists");
    assert_eq!(updated.status, MessageStatus::Read);

    bob.node.shutdown().await;
    alice.node.shutdown().await;
}
