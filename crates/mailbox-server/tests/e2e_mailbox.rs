//! End-to-end integration test: 3 offline `p2p-core` nodes communicating over a real
//! `mailbox-server` HTTP/1.1 + SQLite server with automatic `DeviceCertificate` lookup
//! and full E2EE (Double Ratchet + Sender Keys).

use std::net::SocketAddr;
use std::sync::Arc;

use mailbox_server::{MailboxStore, spawn_mailbox_server};
use p2p_core::testing::TestNode;

#[tokio::test]
async fn three_offline_nodes_exchange_group_invites_and_messages_via_http_mailbox() {
    let store = Arc::new(MailboxStore::open_in_memory().expect("open memory mailbox"));
    let bind: SocketAddr = "127.0.0.1:0".parse().expect("parse bind");
    let server = spawn_mailbox_server(bind, Arc::clone(&store))
        .await
        .expect("spawn mailbox server");
    let url = server.base_url();

    let alice = TestNode::spawn("Alice").await.expect("alice");
    let bob = TestNode::spawn("Bob").await.expect("bob");
    let charlie = TestNode::spawn("Charlie").await.expect("charlie");

    // Configure all 3 nodes with the HTTP mailbox URL (automatically publishes DeviceCerts).
    for n in [&alice, &bob, &charlie] {
        n.node
            .configure_mailbox_url(Some(&url))
            .await
            .expect("configure mailbox");
    }

    // Alice creates group with Bob & Charlie WITHOUT any direct P2P session or manual cert registration!
    let group = alice
        .node
        .create_group(
            "Offline HTTP Group".to_owned(),
            vec![bob.node.peer_id(), charlie.node.peer_id()],
        )
        .await
        .expect("alice create group");

    let msg_a = "Hello over HTTP Untrusted Mailbox!";
    alice
        .node
        .send_group_message(group.group_id, msg_a.to_owned())
        .await
        .expect("alice send");

    // Verify stored SQLite envelopes are opaque ciphertext (zero plaintext leakage).
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_millis() as u64;
    let raw_bob = store
        .fetch(&p2p_core::shared::ids::to_hex(&bob.node.peer_id()), now_ms)
        .expect("fetch raw bob");
    assert!(!raw_bob.is_empty());
    for rec in &raw_bob {
        assert!(!rec.payload_b64.contains("Offline HTTP Group"));
        assert!(!rec.payload_b64.contains(msg_a));
    }

    // Bob and Charlie sync from the HTTP mailbox and receive both the group and Alice's message.
    let bob_out = bob.node.sync_from_mailbox().await.expect("bob sync");
    let charlie_out = charlie
        .node
        .sync_from_mailbox()
        .await
        .expect("charlie sync");
    assert!(
        !bob_out.groups_updated.is_empty(),
        "bob received group invite"
    );
    assert!(
        !charlie_out.groups_updated.is_empty(),
        "charlie received group invite"
    );
    assert_eq!(bob_out.group_messages.len(), 1);
    assert_eq!(charlie_out.group_messages.len(), 1);
    assert_eq!(bob_out.group_messages[0].body, msg_a);
    assert_eq!(charlie_out.group_messages[0].body, msg_a);

    // Bob replies -> Alice and Charlie sync from the HTTP mailbox and decrypt Bob's reply.
    let msg_b = "Bob replying offline via HTTP Mailbox!";
    bob.node
        .send_group_message(group.group_id, msg_b.to_owned())
        .await
        .expect("bob send");

    let alice_out = alice.node.sync_from_mailbox().await.expect("alice sync");
    let charlie_out2 = charlie
        .node
        .sync_from_mailbox()
        .await
        .expect("charlie sync 2");
    assert_eq!(alice_out.group_messages.len(), 1);
    assert_eq!(charlie_out2.group_messages.len(), 1);
    assert_eq!(alice_out.group_messages[0].body, msg_b);
    assert_eq!(charlie_out2.group_messages[0].body, msg_b);

    for n in [&alice, &bob, &charlie] {
        let msgs = n
            .node
            .list_group_messages(group.group_id, 50)
            .await
            .expect("list msgs");
        assert_eq!(msgs.len(), 2);
        n.node.shutdown().await;
    }
    server.shutdown();
}
