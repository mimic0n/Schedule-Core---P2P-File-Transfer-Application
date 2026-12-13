//! Stage 11 integration tests (SPEC §19.0, §19.3):
//! 1. Two linked devices under the same `AccountId` sync history and read state idempotently
//!    via Double Ratchet E2EE + untrusted mailbox, and device revocation blocks future sends.
//! 2. Offline-first E2EE group chat with 3 members (Alice, Bob, Charlie) via untrusted mailbox,
//!    proving the intermediary cannot read plaintext or group metadata.

use std::sync::Arc;

use p2p_core::mailbox::InMemoryMailbox;
use p2p_core::store::{ContactRecord, MessageRecord};
use p2p_core::testing::TestNode;
use shared::hlc::Hlc;
use shared::ids::new_msg_id;
use shared::ui_types::{MessageStatus, TrustLevel};

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[tokio::test]
async fn two_linked_devices_sync_history_and_read_state_idempotently() {
    let mailbox = Arc::new(InMemoryMailbox::new());

    let desktop = TestNode::spawn("Alice-Desktop").await.expect("desktop");
    let laptop = TestNode::spawn("Alice-Laptop").await.expect("laptop");

    desktop.node.attach_mailbox(mailbox.clone()).await;
    laptop.node.attach_mailbox(mailbox.clone()).await;

    // 1. Seed a contact + 1 incoming message + 1 outgoing message on Desktop.
    let bob_peer = [0xBB; 32];
    desktop
        .node
        .store()
        .upsert_contact(ContactRecord {
            peer_id: bob_peer,
            display_name: "Bob".to_owned(),
            trust: TrustLevel::Verified,
            auto_accept_files: true,
            created_at_ms: 1_000,
            last_seen_ms: None,
        })
        .await
        .expect("upsert bob");

    let incoming_id = new_msg_id();
    desktop
        .node
        .store()
        .insert_message(MessageRecord {
            peer_id: bob_peer,
            msg_id: incoming_id,
            from_me: false,
            seq: 1,
            hlc: Hlc::new(2_000, 0),
            body: "Hi Alice from Bob".to_owned(),
            reply_to: None,
            status: MessageStatus::Delivered,
            created_at_ms: 2_000,
        })
        .await
        .expect("insert incoming");

    // 2. Link Laptop to Desktop's AccountId via DeviceLinkBundle.
    let bundle = desktop.node.create_device_link_bundle().await;
    let laptop_cert = laptop
        .node
        .link_device_from_bundle(bundle)
        .await
        .expect("link laptop");
    desktop
        .node
        .register_device_certificate(laptop_cert)
        .await
        .expect("register laptop cert on desktop");

    assert_eq!(
        desktop.node.account_id().await,
        laptop.node.account_id().await,
        "linked devices must share the exact same AccountId"
    );
    assert_ne!(
        desktop.node.peer_id(),
        laptop.node.peer_id(),
        "each device must keep its own distinct DeviceId"
    );

    // 3. Push encrypted history sync and mark incoming message read on Desktop (Laptop offline).
    let pushed = desktop
        .node
        .push_history_sync_to_device(laptop.node.peer_id())
        .await
        .expect("push history");
    assert!(pushed >= 2);

    let _ = desktop
        .node
        .mark_read(bob_peer, incoming_id)
        .await
        .expect("mark read");

    // Verify untrusted mailbox holds ONLY ciphertext (zero plaintext leakage).
    let raw_payloads = mailbox.inspect_raw_payloads(laptop.node.peer_id());
    assert!(!raw_payloads.is_empty());
    for raw in &raw_payloads {
        assert!(
            !contains_subslice(raw, b"Hi Alice from Bob"),
            "mailbox must never contain plaintext message body"
        );
    }

    // 4. Laptop pulls from mailbox and verifies contact + message + Read status synced!
    let outcome = laptop.node.sync_from_mailbox().await.expect("laptop sync");
    assert!(outcome.sync_events_applied >= 3);

    let laptop_msgs = laptop
        .node
        .list_messages(bob_peer, None, 50)
        .await
        .expect("laptop msgs");
    assert_eq!(laptop_msgs.len(), 1);
    assert_eq!(laptop_msgs[0].body, "Hi Alice from Bob");
    assert_eq!(laptop_msgs[0].status, MessageStatus::Read);

    // Second sync is idempotent (no duplicate events applied).
    let outcome2 = laptop
        .node
        .sync_from_mailbox()
        .await
        .expect("laptop sync 2");
    assert_eq!(outcome2.sync_events_applied, 0);

    // 5. Revoking Laptop blocks Desktop from encrypting further sync data to it.
    let _rev = desktop
        .node
        .revoke_device(laptop.node.peer_id())
        .await
        .expect("revoke laptop");
    assert!(
        desktop
            .node
            .push_history_sync_to_device(laptop.node.peer_id())
            .await
            .is_err(),
        "must refuse to encrypt for a revoked device"
    );

    desktop.node.shutdown().await;
    laptop.node.shutdown().await;
}

#[tokio::test]
async fn offline_first_e2ee_group_chat_with_three_members_and_untrusted_mailbox() {
    let mailbox = Arc::new(InMemoryMailbox::new());

    let alice = TestNode::spawn("Alice").await.expect("alice");
    let bob = TestNode::spawn("Bob").await.expect("bob");
    let charlie = TestNode::spawn("Charlie").await.expect("charlie");

    for n in [&alice, &bob, &charlie] {
        n.node.attach_mailbox(mailbox.clone()).await;
    }

    // Exchange signed DeviceCertificates among the 3 members (simulating prior pairing).
    let certs = [
        alice.node.device_certificate().await,
        bob.node.device_certificate().await,
        charlie.node.device_certificate().await,
    ];
    for n in [&alice, &bob, &charlie] {
        for c in &certs {
            n.node
                .register_device_certificate(c.clone())
                .await
                .expect("register cert");
        }
    }

    // 1. Alice creates group "Core Team" and sends an offline-first E2EE message.
    let group_name = "Core Team";
    let secret_msg = "Secret group launch plan #42";
    let group = alice
        .node
        .create_group(
            group_name.to_owned(),
            vec![bob.node.peer_id(), charlie.node.peer_id()],
        )
        .await
        .expect("create group");
    assert_eq!(group.members.len(), 3);

    alice
        .node
        .send_group_message(group.group_id, secret_msg.to_owned())
        .await
        .expect("alice send group msg");

    // 2. Security check: untrusted mailbox MUST NOT see plaintext OR group name!
    for member_id in [bob.node.peer_id(), charlie.node.peer_id()] {
        let raw_payloads = mailbox.inspect_raw_payloads(member_id);
        assert!(!raw_payloads.is_empty());
        for raw in &raw_payloads {
            assert!(
                !contains_subslice(raw, secret_msg.as_bytes()),
                "mailbox must never contain group plaintext"
            );
            assert!(
                !contains_subslice(raw, group_name.as_bytes()),
                "mailbox must never contain group name/structure in plaintext"
            );
        }
    }

    // 3. Bob and Charlie come online and pull from the untrusted mailbox.
    let bob_out = bob.node.sync_from_mailbox().await.expect("bob sync");
    let charlie_out = charlie
        .node
        .sync_from_mailbox()
        .await
        .expect("charlie sync");
    assert_eq!(bob_out.groups_updated.len(), 1);
    assert_eq!(charlie_out.groups_updated.len(), 1);
    assert_eq!(bob_out.group_messages.len(), 1);
    assert_eq!(charlie_out.group_messages.len(), 1);
    assert_eq!(bob_out.group_messages[0].body, secret_msg);
    assert_eq!(charlie_out.group_messages[0].body, secret_msg);

    // 4. Bob replies in the group; Alice and Charlie sync and decrypt Bob's message.
    let bob_reply = "Roger that from Bob";
    bob.node
        .send_group_message(group.group_id, bob_reply.to_owned())
        .await
        .expect("bob send group msg");

    let alice_out = alice.node.sync_from_mailbox().await.expect("alice sync");
    let charlie_out2 = charlie
        .node
        .sync_from_mailbox()
        .await
        .expect("charlie sync 2");
    assert_eq!(alice_out.group_messages.len(), 1);
    assert_eq!(alice_out.group_messages[0].body, bob_reply);
    assert_eq!(charlie_out2.group_messages.len(), 1);
    assert_eq!(charlie_out2.group_messages[0].body, bob_reply);

    // All 3 members now have both messages in their local SQLCipher DB.
    for n in [&alice, &bob, &charlie] {
        let msgs = n
            .node
            .list_group_messages(group.group_id, 50)
            .await
            .expect("list group msgs");
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0].body, secret_msg);
        assert_eq!(msgs[1].body, bob_reply);
    }

    alice.node.shutdown().await;
    bob.node.shutdown().await;
    charlie.node.shutdown().await;
}

#[tokio::test]
async fn group_reply_to_and_message_deletion_work_end_to_end() {
    let mailbox = Arc::new(InMemoryMailbox::new());
    let alice = TestNode::spawn("Alice").await.expect("alice");
    let bob = TestNode::spawn("Bob").await.expect("bob");

    alice.node.attach_mailbox(mailbox.clone()).await;
    bob.node.attach_mailbox(mailbox.clone()).await;

    let group = alice
        .node
        .create_group("Reply & Delete Group".to_owned(), vec![bob.node.peer_id()])
        .await
        .expect("create group");

    let m1 = alice
        .node
        .send_group_message(group.group_id, "Original message".to_owned())
        .await
        .expect("alice send");
    let _ = bob.node.sync_from_mailbox().await.expect("bob sync 1");

    let m2 = bob
        .node
        .send_group_message_with_reply(group.group_id, "Replying to original".to_owned(), Some(m1))
        .await
        .expect("bob reply");
    let _ = alice.node.sync_from_mailbox().await.expect("alice sync 2");

    let alice_msgs = alice
        .node
        .list_group_messages(group.group_id, 50)
        .await
        .expect("list group msgs");
    assert_eq!(alice_msgs.len(), 2);
    assert_eq!(alice_msgs[0].msg_id, m1);
    assert_eq!(alice_msgs[0].reply_to, None);
    assert_eq!(alice_msgs[1].msg_id, m2);
    assert_eq!(alice_msgs[1].reply_to, Some(m1));

    // Delete m1 in group chat on Alice's side.
    assert!(
        alice
            .node
            .delete_group_message(group.group_id, m1)
            .await
            .expect("delete group msg")
    );
    let remaining = alice
        .node
        .list_group_messages(group.group_id, 50)
        .await
        .expect("list remaining");
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].msg_id, m2);

    // Direct message delete_message also removes from messages + outbox.
    alice
        .node
        .store()
        .upsert_contact(p2p_core::store::ContactRecord {
            peer_id: bob.node.peer_id(),
            display_name: "Bob".to_owned(),
            trust: shared::ui_types::TrustLevel::Unverified,
            auto_accept_files: false,
            created_at_ms: 1,
            last_seen_ms: None,
        })
        .await
        .expect("upsert contact");
    let dm_id = alice
        .node
        .send_message(bob.node.peer_id(), "Temp DM".to_owned(), None)
        .await
        .expect("send dm");
    assert!(
        alice
            .node
            .delete_message(bob.node.peer_id(), dm_id)
            .await
            .expect("delete dm")
    );
    let dm_list = alice
        .node
        .list_messages(bob.node.peer_id(), None, 20)
        .await
        .expect("list dm");
    assert!(dm_list.is_empty());

    alice.node.shutdown().await;
    bob.node.shutdown().await;
}

#[tokio::test]
async fn account_and_device_x25519_keys_persist_across_node_restarts() {
    use p2p_core::identity::{InMemorySecretStore, LocalIdentity};
    use p2p_core::net::endpoint::EndpointConfig;
    use p2p_core::store::Store;
    use p2p_core::{Node, NodeConfig};
    use zeroize::Zeroizing;

    let secrets = Arc::new(InMemorySecretStore::new());
    let db_key = Zeroizing::new([0x77; 32]);
    let svc = "rustp2p-persist-test".to_owned();

    // First boot: creates AccountIdentity + DeviceX25519Key in SecretStore.
    let id1 = LocalIdentity::load_or_create_with_service(secrets.as_ref(), &svc).expect("id1");
    let store1 = Store::open_in_memory(&db_key).await.expect("store1");
    let (node1, _rx1) = Node::start_with_secrets(
        id1,
        store1,
        NodeConfig {
            display_name: "Persist".to_owned(),
            endpoint: EndpointConfig::local_test(),
        },
        secrets.clone(),
        svc.clone(),
    )
    .await
    .expect("start node1");

    let acct1 = node1.account_id().await;
    let cert1 = node1.device_certificate().await;
    node1.shutdown().await;

    // Second boot with the same SecretStore: must reload identical AccountId & X25519 public key.
    let id2 = LocalIdentity::load_or_create_with_service(secrets.as_ref(), &svc).expect("id2");
    let store2 = Store::open_in_memory(&db_key).await.expect("store2");
    let (node2, _rx2) = Node::start_with_secrets(
        id2,
        store2,
        NodeConfig {
            display_name: "Persist".to_owned(),
            endpoint: EndpointConfig::local_test(),
        },
        secrets.clone(),
        svc,
    )
    .await
    .expect("start node2");

    let acct2 = node2.account_id().await;
    let cert2 = node2.device_certificate().await;
    assert_eq!(acct1, acct2, "AccountId must persist across restarts");
    assert_eq!(
        cert1.device_x25519_pub, cert2.device_x25519_pub,
        "DeviceX25519Key must persist across restarts"
    );
    node2.shutdown().await;
}

#[tokio::test]
async fn live_p2p_three_member_group_create_and_chat_without_mailbox() {
    use std::time::Duration;

    use p2p_core::NodeEvent;
    use p2p_core::net::session::SessionState;
    use shared::ui_types::TicketOptions;

    const TIMEOUT: Duration = Duration::from_secs(10);

    async fn pair_live(a: &mut TestNode, b: &mut TestNode) {
        let a_id = a.node.peer_id();
        let b_id = b.node.peer_id();
        let ticket = a
            .node
            .create_ticket(TicketOptions {
                include_direct_addrs: true,
                expires_in_hours: 1,
            })
            .await
            .expect("create ticket");

        let b_node = b.node.clone();
        let t = ticket.ticket.clone();
        let pair_task = tokio::spawn(async move { b_node.add_contact_from_ticket(&t).await });

        let req = a
            .wait_event(TIMEOUT, |ev| match ev {
                NodeEvent::PairingRequest(info) => Some(info),
                _ => None,
            })
            .await
            .expect("pairing request");
        a.node
            .respond_pairing(&req.request_id, true)
            .await
            .expect("accept pairing");
        pair_task.await.expect("pair join").expect("pair succeeded");

        a.wait_event(TIMEOUT, |ev| match ev {
            NodeEvent::PeerStatusChanged {
                peer_id,
                state: SessionState::Ready,
                ..
            } if peer_id == b_id => Some(()),
            _ => None,
        })
        .await
        .expect("a ready");
        b.wait_event(TIMEOUT, |ev| match ev {
            NodeEvent::PeerStatusChanged {
                peer_id,
                state: SessionState::Ready,
                ..
            } if peer_id == a_id => Some(()),
            _ => None,
        })
        .await
        .expect("b ready");
    }

    let mut alice = TestNode::spawn("Alice").await.expect("alice");
    let mut bob = TestNode::spawn("Bob").await.expect("bob");
    let mut charlie = TestNode::spawn("Charlie").await.expect("charlie");

    // Star topology: Alice <-> Bob and Alice <-> Charlie (Bob & Charlie are NOT directly paired).
    pair_live(&mut alice, &mut bob).await;
    pair_live(&mut alice, &mut charlie).await;

    // Create group immediately (without waiting manually for DeviceCert exchange).
    let group = alice
        .node
        .create_group(
            "Team 3".to_owned(),
            vec![bob.node.peer_id(), charlie.node.peer_id()],
        )
        .await
        .expect("alice create group");

    // Both Bob and Charlie must receive GroupUpdated and persist the group.
    bob.wait_event(TIMEOUT, |ev| match ev {
        NodeEvent::GroupUpdated(g) if g.group_id == group.group_id => Some(g),
        _ => None,
    })
    .await
    .expect("bob receives group invite");

    charlie
        .wait_event(TIMEOUT, |ev| match ev {
            NodeEvent::GroupUpdated(g) if g.group_id == group.group_id => Some(g),
            _ => None,
        })
        .await
        .expect("charlie receives group invite");

    // 1. Alice sends -> Bob and Charlie both receive.
    alice
        .node
        .send_group_message(group.group_id, "Hi from Alice".to_owned())
        .await
        .expect("alice send");
    bob.wait_event(TIMEOUT, |ev| match ev {
        NodeEvent::GroupMessageReceived(m)
            if m.group_id == group.group_id && m.body == "Hi from Alice" =>
        {
            Some(m)
        }
        _ => None,
    })
    .await
    .expect("bob receives alice msg");
    charlie
        .wait_event(TIMEOUT, |ev| match ev {
            NodeEvent::GroupMessageReceived(m)
                if m.group_id == group.group_id && m.body == "Hi from Alice" =>
            {
                Some(m)
            }
            _ => None,
        })
        .await
        .expect("charlie receives alice msg");

    // 2. Bob sends -> Alice AND Charlie (via Alice relay) both receive!
    bob.node
        .send_group_message(group.group_id, "Hi from Bob".to_owned())
        .await
        .expect("bob send");
    alice
        .wait_event(TIMEOUT, |ev| match ev {
            NodeEvent::GroupMessageReceived(m)
                if m.group_id == group.group_id && m.body == "Hi from Bob" =>
            {
                Some(m)
            }
            _ => None,
        })
        .await
        .expect("alice receives bob msg");
    charlie
        .wait_event(TIMEOUT, |ev| match ev {
            NodeEvent::GroupMessageReceived(m)
                if m.group_id == group.group_id && m.body == "Hi from Bob" =>
            {
                Some(m)
            }
            _ => None,
        })
        .await
        .expect("charlie receives bob msg");

    // 3. Charlie sends -> Alice AND Bob (via Alice relay) both receive!
    charlie
        .node
        .send_group_message(group.group_id, "Hi from Charlie".to_owned())
        .await
        .expect("charlie send");
    alice
        .wait_event(TIMEOUT, |ev| match ev {
            NodeEvent::GroupMessageReceived(m)
                if m.group_id == group.group_id && m.body == "Hi from Charlie" =>
            {
                Some(m)
            }
            _ => None,
        })
        .await
        .expect("alice receives charlie msg");
    bob.wait_event(TIMEOUT, |ev| match ev {
        NodeEvent::GroupMessageReceived(m)
            if m.group_id == group.group_id && m.body == "Hi from Charlie" =>
        {
            Some(m)
        }
        _ => None,
    })
    .await
    .expect("bob receives charlie msg");

    for (name, n) in [("Alice", &alice), ("Bob", &bob), ("Charlie", &charlie)] {
        let msgs = n
            .node
            .list_group_messages(group.group_id, 50)
            .await
            .expect("list group msgs");
        assert_eq!(msgs.len(), 3, "{name} should have all 3 group messages");
    }

    alice.node.shutdown().await;
    bob.node.shutdown().await;
    charlie.node.shutdown().await;
}
