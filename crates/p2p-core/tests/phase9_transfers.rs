//! Stage 9 integration tests: custom bandwidth limiting, multi-recipient fan-out,
//! and nested folder transfer (SPEC §19.0, §19.1).

use std::time::{Duration, Instant};

use p2p_core::NodeEvent;
use p2p_core::files::bandwidth::BandwidthLimiter;
use p2p_core::files::hashing::hash_file_streaming;
use p2p_core::files::receiver::{ReceiverTransferSpec, receive_file_blocks};
use p2p_core::files::sender::{SenderTransferSpec, stream_file_blocks_with_limiter};
use p2p_core::net::session::SessionState;
use p2p_core::store::{ContactRecord, Store, TransferRecord};
use p2p_core::testing::TestNode;
use shared::ids::{new_transfer_id, to_hex};
use shared::limits::FILE_BLOCK_SIZE;
use shared::ui_types::{Settings, TicketOptions, TransferState, TrustLevel};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

async fn pair_nodes(alice: &mut TestNode, bob: &mut TestNode) {
    let timeout = Duration::from_secs(30);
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
        .wait_event(timeout, |ev| match ev {
            NodeEvent::PairingRequest(info) => Some(info),
            _ => None,
        })
        .await
        .expect("alice pairing request");

    alice
        .node
        .respond_pairing(&req.request_id, true)
        .await
        .expect("accept pairing");

    pair_task.await.expect("join pair").expect("pairing ok");

    alice
        .wait_event(timeout, |ev| match ev {
            NodeEvent::PeerStatusChanged {
                peer_id,
                state: SessionState::Ready,
                ..
            } if peer_id == bob_id => Some(()),
            _ => None,
        })
        .await
        .expect("alice ready");

    bob.wait_event(timeout, |ev| match ev {
        NodeEvent::PeerStatusChanged {
            peer_id,
            state: SessionState::Ready,
            ..
        } if peer_id == alice_id => Some(()),
        _ => None,
    })
    .await
    .expect("bob ready");
}

async fn wait_for_completed_count(
    rx: &mut mpsc::Receiver<NodeEvent>,
    expected_count: usize,
    timeout: Duration,
) -> usize {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut completed = 0usize;
    while completed < expected_count {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        match tokio::time::timeout(deadline - now, rx.recv()).await {
            Ok(Some(NodeEvent::TransferStateChanged {
                state: TransferState::Completed,
                ..
            })) => {
                completed += 1;
            }
            Ok(Some(_)) => {}
            _ => break,
        }
    }
    completed
}

#[tokio::test]
async fn bandwidth_limited_file_transfer_respects_configured_rate() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src_path = tmp.path().join("throttled.bin");
    let dst_dir = tmp.path().join("downloads");
    std::fs::create_dir_all(&dst_dir).expect("mkdir");

    // 256 KiB payload at 512 KiB/s -> expected ~500 ms.
    let payload: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 251) as u8).collect();
    std::fs::write(&src_path, &payload).expect("write payload");
    let (src_sha, file_size) = hash_file_streaming(&src_path, |_| {}).await.expect("hash");

    let db_key = Zeroizing::new([0x31; 32]);
    let store = Store::open_in_memory(&db_key).await.expect("store");
    let peer = [0xAA; 32];
    store
        .upsert_contact(ContactRecord {
            peer_id: peer,
            display_name: "Peer".to_owned(),
            trust: TrustLevel::Verified,
            auto_accept_files: true,
            created_at_ms: 1_000,
            last_seen_ms: None,
        })
        .await
        .expect("contact");

    let tid = new_transfer_id();
    store
        .upsert_transfer(TransferRecord {
            transfer_id: tid,
            peer_id: peer,
            outgoing: false,
            file_name: "throttled.bin".to_owned(),
            size: file_size,
            sha256: src_sha,
            block_size: FILE_BLOCK_SIZE,
            state: TransferState::Transferring,
            local_path: Some(dst_dir.to_string_lossy().into_owned()),
            src_mtime: None,
            blocks_done: 0,
            error: None,
            created_at_ms: 1_000,
            updated_at_ms: 1_000,
            batch_id: None,
            relative_path: None,
        })
        .await
        .expect("transfer");

    let s_spec = SenderTransferSpec {
        transfer_id: tid,
        path: src_path,
        size: file_size,
        block_size: FILE_BLOCK_SIZE,
        sha256: src_sha,
        src_mtime: None,
    };
    let r_spec = ReceiverTransferSpec {
        transfer_id: tid,
        file_name: "throttled.bin".to_owned(),
        size: file_size,
        block_size: FILE_BLOCK_SIZE,
        sha256: src_sha,
        download_dir: dst_dir.clone(),
        relative_path: None,
    };

    let limiter = BandwidthLimiter::from_kbps(512);
    let (mut s_tx, mut r_rx) = tokio::io::duplex(256 * 1024);
    let (mut r_tx, mut s_rx) = tokio::io::duplex(16 * 1024);
    let cancel = CancellationToken::new();
    let c1 = cancel.clone();
    let c2 = cancel.clone();

    let start = Instant::now();
    let (s_res, r_res) = tokio::join!(
        async move {
            stream_file_blocks_with_limiter(
                &s_spec,
                &[],
                &mut s_tx,
                &mut s_rx,
                &c1,
                Some(&limiter),
                |_| {},
            )
            .await
        },
        async move { receive_file_blocks(&r_spec, &store, &mut r_rx, &mut r_tx, &c2, |_| {}).await }
    );
    let elapsed_ms = start.elapsed().as_millis();

    s_res.expect("sender ok");
    let outcome = r_res.expect("receiver ok");
    assert_eq!(outcome.bytes_total, file_size);
    assert!(
        (380..=700).contains(&elapsed_ms),
        "expected ~500ms for 256 KiB at 512 KiB/s, got {elapsed_ms}ms"
    );
}

#[tokio::test]
async fn multi_recipient_and_nested_folder_transfer_end_to_end() {
    let mut alice = TestNode::spawn("Alice").await.expect("spawn alice");
    let mut bob = TestNode::spawn("Bob").await.expect("spawn bob");
    let mut charlie = TestNode::spawn("Charlie").await.expect("spawn charlie");

    let bob_dl = tempfile::tempdir().expect("bob dl");
    let charlie_dl = tempfile::tempdir().expect("charlie dl");

    bob.node
        .store()
        .save_settings(&Settings {
            download_dir: bob_dl.path().to_string_lossy().into_owned(),
            ..Settings::default()
        })
        .await
        .expect("bob settings");
    charlie
        .node
        .store()
        .save_settings(&Settings {
            download_dir: charlie_dl.path().to_string_lossy().into_owned(),
            ..Settings::default()
        })
        .await
        .expect("charlie settings");

    pair_nodes(&mut alice, &mut bob).await;
    pair_nodes(&mut alice, &mut charlie).await;

    // Enable auto-accept on Bob and Charlie for Alice so transfers complete without manual prompts.
    for receiver in [&bob, &charlie] {
        let mut c = receiver
            .node
            .store()
            .get_contact(alice.node.peer_id())
            .await
            .expect("get contact")
            .expect("alice contact");
        c.trust = TrustLevel::Verified;
        c.auto_accept_files = true;
        receiver
            .node
            .store()
            .upsert_contact(c)
            .await
            .expect("update contact");
    }

    // 1. Multi-recipient single-file fan-out (Alice -> Bob & Charlie).
    let src_dir = tempfile::tempdir().expect("src");
    let multi_file = src_dir.path().join("broadcast.bin");
    let multi_data: Vec<u8> = (0..(128 * 1024)).map(|i| (i % 199) as u8).collect();
    std::fs::write(&multi_file, &multi_data).expect("write multi");
    let (multi_sha, _) = hash_file_streaming(&multi_file, |_| {})
        .await
        .expect("hash multi");

    let (batch_id, tids) = alice
        .node
        .offer_files_to_peers(&[bob.node.peer_id(), charlie.node.peer_id()], &[multi_file])
        .await
        .expect("offer multi");
    assert_eq!(tids.len(), 2);

    let (bob_done, charlie_done) = tokio::join!(
        wait_for_completed_count(&mut bob.events, 1, Duration::from_secs(15)),
        wait_for_completed_count(&mut charlie.events, 1, Duration::from_secs(15)),
    );
    assert_eq!(bob_done, 1, "Bob should complete multi-recipient transfer");
    assert_eq!(
        charlie_done, 1,
        "Charlie should complete multi-recipient transfer"
    );

    // Verify both receivers persisted the same batch_id and identical file SHA-256.
    for (name, dl_dir, receiver) in [
        ("Bob", bob_dl.path(), &bob),
        ("Charlie", charlie_dl.path(), &charlie),
    ] {
        let got_path = dl_dir.join("broadcast.bin");
        assert!(got_path.exists(), "{name} missing broadcast.bin");
        let (got_sha, _) = hash_file_streaming(&got_path, |_| {})
            .await
            .expect("hash received");
        assert_eq!(got_sha, multi_sha, "{name} SHA mismatch");

        let transfers = receiver.node.list_transfers().await.expect("list");
        assert!(
            transfers.iter().any(|t| t.batch_id == Some(batch_id)),
            "{name} missing batch_id {}",
            to_hex(&batch_id)
        );
    }

    // 2. Nested folder transfer (Alice -> Bob).
    let folder_root = src_dir.path().join("docs-pack");
    std::fs::create_dir_all(folder_root.join("sub/nested")).expect("mkdir folder");
    std::fs::write(folder_root.join("readme.txt"), b"hello folder").expect("write 1");
    std::fs::write(
        folder_root.join("sub/nested/data.bin"),
        vec![0x42u8; 40_000],
    )
    .expect("write 2");

    let (_folder_batch, folder_tids) = alice
        .node
        .offer_folder(&[bob.node.peer_id()], &folder_root)
        .await
        .expect("offer folder");
    assert_eq!(folder_tids.len(), 2);

    let bob_folder_done =
        wait_for_completed_count(&mut bob.events, 2, Duration::from_secs(15)).await;
    assert_eq!(
        bob_folder_done, 2,
        "Bob should receive both nested folder files"
    );

    let f1 = bob_dl.path().join("docs-pack/readme.txt");
    let f2 = bob_dl.path().join("docs-pack/sub/nested/data.bin");
    assert_eq!(std::fs::read(&f1).expect("read f1"), b"hello folder");
    assert_eq!(std::fs::read(&f2).expect("read f2"), vec![0x42u8; 40_000]);

    alice.node.shutdown().await;
    bob.node.shutdown().await;
    charlie.node.shutdown().await;
}
