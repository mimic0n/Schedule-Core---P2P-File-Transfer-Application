# UPDATED.md — Nhật ký Cập nhật Mã nguồn & Xây dựng Hệ thống (RustP2P v2)

> Tài liệu tổng hợp trực quan toàn bộ quá trình xây dựng và cập nhật mã nguồn của **RustP2P v2** (`crates/shared`, `crates/p2p-core`, `crates/mailbox-server`, `src-tauri`, `src-ui`, CI/CD) từ khởi tạo workspace đến hoàn thiện Giai đoạn 11 và Untrusted HTTP Mailbox Server.
>
> **Cập nhật lần cuối:** `2026-12-13 02:31 (+07:00)` · **Commit gần nhất trước đợt sửa:** `653fe45`

---

## 1. Tổng quan Tiến độ & Chỉ số Hệ thống

| Hạng mục | Trạng thái | Chi tiết |
| :--- | :---: | :--- |
| **Giai đoạn đã hoàn thành** | ✅ **12 / 12** | GĐ 0 → GĐ 8 (MVP) + GĐ 9 → GĐ 11 (Roadmap sau MVP) |
| **Tổng số commit** | `3` | `61363a9` → `783c181` → `653fe45` |
| **Tổng dòng mã thay đổi** | `+31,911 / -308` | Thuần 100% Rust (không viết JS/TS thủ công) |
| **Thành phần Workspace** | `5 crates` | `crates/shared`, `crates/p2p-core`, `crates/mailbox-server`, `src-tauri`, `src-ui` |
| **Migrations SQLCipher** | `3 bản` | `0001_init.sql`, `0002_transfer_groups.sql`, `0003_groups_and_devices.sql` |
| **CI/CD Workflows** | `2 pipelines` | `.github/workflows/ci.yml` · `.github/workflows/release.yml` |

### Sơ đồ Lộ trình Xây dựng (GĐ 0 → GĐ 11)

```mermaid
flowchart LR
    subgraph C1["Commit 61363a9 · 2026-12-10 00:03"]
        P0["GĐ 0–1\nWorkspace & shared"] --> P2["GĐ 2\nIdentity & SQLCipher"]
        P2 --> P3["GĐ 3\nIroh QUIC & Pairing"]
        P3 --> P4["GĐ 4\nChat 1-1 & Outbox"]
        P4 --> P5["GĐ 5\nFile Engine Zero-OOM"]
    end

    subgraph C2["Commit 783c181 · 2026-12-10 16:30"]
        P6["GĐ 6\nTauri v2 IPC & Throttle"] --> P7["GĐ 7\nLeptos 0.8 WASM UI"]
        P7 --> P8["GĐ 8\nLog, Tray, Profile, Build"]
    end

    subgraph C3["Commit 653fe45 · 2026-12-12 01:47"]
        P9["GĐ 9\nFolder, Multi-send,\nBandwidth Limit"] --> P10["GĐ 10\nAuto-Updater &\nCode Signing"]
        P10 --> P11["GĐ 11\nGroup Chat E2EE &\nMulti-Device Sync"]
    end

    P5 --> P6
    P8 --> P9
```

---

## 2. Kiến trúc Hệ thống Hiện tại

```mermaid
flowchart TD
    UI["src-ui (Leptos 0.8 CSR → WASM)\nSidebar · ChatPane · TransferTray · Modals · i18n (vi/en)"]
    IPC["Tauri v2 IPC + Events (10 Hz EMA Throttle)\nCSP chặt · core:default · dialog:allow-open · updater:default · process:allow-restart"]
    TAURI["src-tauri\nCommands · Events · State · Tray · Rotating Logs · Updater"]
    CORE["crates/p2p-core\nNode · Identity/Keyring · Net(iroh QUIC + mDNS) · Chat/Outbox\nFiles(Zero-OOM, Folder, Bandwidth) · Crypto(Double Ratchet + Sender Keys)\nGroupSync · UntrustedMailbox · Store(SQLCipher)"]
    SHARED["crates/shared (no tokio/iroh/rusqlite — WASM compatible)\nwire.rs · hlc.rs · ids.rs · limits.rs · safety.rs · ui_types.rs"]

    UI <--> IPC <--> TAURI --> CORE
    UI -.-> SHARED
    TAURI -.-> SHARED
    CORE -.-> SHARED
```

---

## 3. Chi tiết Các Đợt Cập nhật Mã nguồn (Git History)

### 🟠 Đợt 5 — LAN Nearby: Tự phát hiện & Kết bạn 1 chạm trong mạng cục bộ không cần Ticket (`2026-12-13 02:31 +07:00`)
> **Mục tiêu:** Triển khai **Phương án 1 (LAN Nearby)** giúp đồng nghiệp trong cùng mạng cục bộ/công ty tự nhìn thấy nhau qua mDNS (Tên hiển thị + 8 ký tự ID) và bấm 1 chạm để gửi yêu cầu kết bạn mà không cần copy/dán ticket thủ công, vẫn giữ bước bấm **Chấp nhận** và xác minh **Safety Number**.

| Hạng mục | Chi tiết triển khai | Tệp mã nguồn trọng tâm |
| :--- | :--- | :--- |
| **1. Kiểu dữ liệu & Cài đặt (`shared`)** | • Thêm `NearbyPeerInfo { peer_id, short_id, display_name }`, sự kiện `event_names::NEARBY_PEERS_CHANGED`, hằng `LAN_NEARBY_TICKET_ID = [0u8; 16]`, và cờ `Settings.lan_nearby_enabled` (mặc định `true`). | `crates/shared/src/limits.rs`<br>`crates/shared/src/ui_types.rs` |
| **2. Khám phá mDNS & Ghép đôi 1 chạm (`p2p-core`)** | • Quảng bá `display_name` qua `UserData` (`rp2p:<tên>`) trên `iroh-mdns-address-lookup` khi bật `lan_nearby_enabled` (xóa ngay khi tắt).<br>• Vòng lặp `run_mdns_nearby_loop` lắng nghe `MdnsAddressLookup::subscribe()` (`tokio-stream = "=0.1.19"` sẵn trong `Cargo.lock`), tự lọc các máy đã có trong danh bạ và phát `NodeEvent::NearbyPeersChanged`.<br>• `Node::pair_nearby_peer` gửi thẳng `PairRequest` với `LAN_NEARBY_TICKET_ID`. `run_accept_loop` và `handle_incoming_pairing` chỉ chấp nhận khi `lan_nearby_enabled == true` và peer đã được phát hiện trên LAN cục bộ, vẫn hiện hộp thoại phê duyệt và lưu trạng thái `Unverified`. | `crates/p2p-core/Cargo.toml`<br>`crates/p2p-core/src/net/endpoint.rs`<br>`crates/p2p-core/src/lib.rs`<br>`crates/p2p-core/tests/phase3_network.rs` |
| **3. IPC, Sự kiện & Giao diện (`src-tauri`, `src-ui`)** | • Thêm 2 lệnh IPC `list_nearby_peers`, `pair_nearby_peer`, cầu nối sự kiện `nearby_peers_changed`, và hot-reload `lan_nearby_enabled` trong `update_settings_impl`.<br>• Thêm mục **Quanh đây (LAN)** (`Nearby (LAN)`) trên `Sidebar` (hiển thị Tên + 8 ký tự ID + nút **Kết nối** 1 chạm) và công tắc bật/tắt trong `SettingsModal` (đầy đủ i18n `vi`/`en`). | `src-tauri/src/{commands,events,lib}.rs`<br>`src-ui/src/{ipc,state}.rs`<br>`src-ui/src/components/{sidebar,modals}.rs`<br>`src-ui/src/i18n/{mod,vi,en}.rs` |

### 🟡 Đợt 4 — Sửa lỗi đa cửa sổ Windows, P2P Auto-Reconnect, Chat nhóm thực tế & Untrusted HTTP Mailbox Server (`2026-12-12 16:26 +07:00`)
> **Mục tiêu:** Khắc phục triệt để các lỗi phát sinh khi debug 3 cửa sổ (`a`, `b`, `c`) cùng lúc trên Windows (xung đột khóa file `os error 32`, app cũ trỏ `127.0.0.1`, các user không thấy nhau Online sau restart, tạo nhóm/nhắn tin nhóm bị rớt gói hoặc mất tin ở mô hình hình sao) và triển khai hoàn chỉnh **Untrusted HTTP Mailbox Server** cho chat nhóm E2EE offline-first.

| Hạng mục | Vấn đề gặp phải & Giải pháp đã triển khai | Tệp mã nguồn trọng tâm |
| :--- | :--- | :--- |
| **1. Chạy song song 3 cửa sổ Windows & nhúng UI cục bộ** | • Chạy 3 lệnh `cargo tauri dev` cùng lúc trên chung `CARGO_TARGET_DIR` gây lỗi Windows khóa file `libresource.a` / `WebView2Loader.dll` (`os error 32`), và binary do `cargo tauri dev` build có `cfg(dev)` nên trỏ WebView tới server dev tạm `127.0.0.1`.<br>• Bật `default = ["custom-protocol"]` trong `src-tauri/Cargo.toml` để `cargo build -p rustp2p-desktop` nhúng trực tiếp `src-ui/dist` vào `.exe` (chạy cục bộ hoàn toàn, build 1 lần rồi mở nhiều cửa sổ `RUSTP2P_PROFILE=a/b/c` song song không đụng lock). | `src-tauri/Cargo.toml` |
| **2. Tự kết nối lại & trạng thái Online sau khi khởi động lại app** | • Khi restart app, `ensure_session_inner` khởi tạo session cho danh bạ cũ với `initial_addr = None`, khiến `session.rs` không bao giờ chủ động dial (`if known_addr.is_some()` luôn `false`), dẫn tới cả 3 user đều `Offline` dù đều đang mở.<br>• Bổ sung `P2pEndpoint::has_discovery()` (`use_n0_preset \|\| mdns_enabled`) và tự động gán `EndpointAddr::new(endpoint_id)` trong `ensure_session_inner` để `iroh` tự phân giải địa chỉ qua Pkarr/DNS/mDNS và kết nối lại ngay khi khởi động. | `crates/p2p-core/src/net/endpoint.rs`<br>`crates/p2p-core/src/lib.rs` |
| **3. Sửa lỗi tạo nhóm, phân phối Sender Key & chuyển tiếp nhóm hình sao** | • `create_group` và `send_group_message` trước đây nuốt lỗi im lặng khi chưa có `DeviceCert`, drop `E2eeEnvelope` khi peer chưa `Ready` (khi chưa gắn mailbox), chỉ gửi `SenderKeyDist` duy nhất lúc `chain_index == 0`, và không chuyển tiếp tin nhóm khi B và C chưa kết bạn trực tiếp.<br>• Thêm hàng đợi `pending_inner_e2ee` / `pending_envelopes` tự xả khi `SessionState::Ready` hoặc nhận `DeviceCert` (kèm tự đồng bộ danh sách nhóm chung `prepare_group_sync_for_peer`); luôn đính kèm `SenderKeyDist` ở `chain_index` hiện tại trước khi mã hóa; thêm `Store::has_group_message` khử trùng; và chuyển tiếp có chống lặp `SenderKeyDist` + `GroupEnvelope` cho thành viên khác trong nhóm. | `crates/p2p-core/src/group_sync.rs`<br>`crates/p2p-core/src/lib.rs`<br>`crates/p2p-core/src/store/mod.rs`<br>`crates/p2p-core/tests/phase11_groups_sync.rs` |
| **4. Untrusted HTTP Mailbox Server & cấu hình UI** | • Tạo crate `crates/mailbox-server` (binary `rustp2p-mailbox`, HTTP/1.1 + SQLite WAL, **0 crate ngoài mới**) lưu gói `E2eeEnvelope` đã mã hóa (TTL) và chứng chỉ công khai `DeviceCertificate` (`/health`, `/v1/mailbox/*`, `/v1/certs/*`).<br>• Triển khai `HttpMailbox`, tự đăng tải/tra cứu `DeviceCertificate` qua mailbox và vòng lặp đồng bộ nền mỗi 3 giây (`run_mailbox_sync_loop`).<br>• Thêm `Settings.mailbox_url` (cấu hình trong hộp thoại Cài đặt `vi`/`en` với hot-reload hoặc qua biến `RUSTP2P_MAILBOX_URL`). | `Cargo.toml`<br>`crates/mailbox-server/src/{lib,main}.rs`<br>`crates/mailbox-server/tests/e2e_mailbox.rs`<br>`crates/p2p-core/src/mailbox.rs`<br>`crates/shared/src/ui_types.rs`<br>`src-tauri/src/{state,commands}.rs`<br>`src-ui/src/{components/modals,i18n/*}.rs` |

### 🟢 Đợt 3 — `653fe45` (`2026-12-12 01:47:19 +07:00`)
> **Mục tiêu:** Hoàn thiện toàn bộ Roadmap sau MVP (Giai đoạn 9, 10, 11) — Truyền thư mục & nhiều người, Giới hạn băng thông, Cập nhật tự động & Ký mã, Chat nhóm E2EE & Đồng bộ đa thiết bị, lưu bền vững khóa Account/X25519 và build lại WASM.
> **Quy mô:** `45 files changed` · `+6,760 insertions` · `-125 deletions`

| Giai đoạn | Tính năng / Thay đổi chính | Tệp mã nguồn trọng tâm |
| :--- | :--- | :--- |
| **GĐ 9 — Truyền thư mục, gửi nhiều người & giới hạn băng thông** | • Bổ sung `FolderOffer`, `BatchFileOffer` tương thích ngược v1 + cờ `CAP_FOLDER_TRANSFER` (`Hello.capabilities`).<br>• `BandwidthLimiter` (Token Bucket `AtomicU64`, lock-free khi `0`, hot-reload theo `Settings`).<br>• Duyệt thư mục không đệ quy, chặn symlink, tính `manifest_sha256`, làm sạch đường dẫn tương đối.<br>• `FileHashCache` băm 1 lần trước khi fan-out tới N peer theo `BatchId`.<br>• Migration `0002_transfer_groups.sql` (`batch_id`, `relative_path`).<br>• Thêm IPC `send_files_to_peers`, `offer_folder`, `offer_path` + UI `MultiSendModal`, preset băng thông. | `crates/p2p-core/src/files/bandwidth.rs`<br>`crates/p2p-core/src/files/folder.rs`<br>`crates/p2p-core/src/files/sanitize.rs`<br>`crates/p2p-core/src/store/migrations/0002_transfer_groups.sql`<br>`crates/p2p-core/tests/phase9_transfers.rs` |
| **GĐ 10 — Cập nhật tự động & Ký mã** | • Ghim `tauri-plugin-updater = "=2.12.0"` và `tauri-plugin-process = "=2.3.1"`.<br>• Bật `createUpdaterArtifacts = true`, endpoint HTTPS GitHub Releases, quyền tối thiểu `updater:default` & `process:allow-restart`.<br>• Chặn restart khi đang có transfer hoạt động (`active_count > 0 && !force`), xả WAL + gửi `Bye` trước khi `restart()`.<br>• Workflow phát hành đa nền tảng (Ubuntu, Windows, macOS) ký Minisign + sinh `latest.json`. | `src-tauri/src/updater.rs`<br>`src-tauri/tauri.conf.json`<br>`src-tauri/capabilities/default.json`<br>`.github/workflows/release.yml` |
| **GĐ 11 — Chat nhóm E2EE & Đồng bộ đa thiết bị** | • Ghim `x25519-dalek = "=3.0.0"`, `hkdf = "=0.13.0"`, `hmac = "=0.13.0"`.<br>• Cài đặt **X25519 + Double Ratchet (XChaCha20-Poly1305) + Sender Keys (HMAC-SHA256 + Ed25519)**.<br>• Tách `AccountIdentity` / `DeviceId`, chứng chỉ `DeviceCertificate`, `DeviceLinkBundle`, `DeviceRevocation` có chữ ký.<br>• Lưu bền vững khóa `AccountIdentity` + `DeviceX25519Key` vào OS keyring (`Node::start_with_secrets`).<br>• `UntrustedMailbox` / `InMemoryMailbox` chỉ lưu `E2eeEnvelope` đã mã hóa.<br>• Migration `0003_groups_and_devices.sql` (6 bảng: `devices`, `groups`, `group_members`, `group_messages`, `crypto_sessions`, `sync_events`).<br>• 7 lệnh IPC + 3 sự kiện mới; UI `Sidebar` nhóm, `ChatPane` nhóm, `CreateGroupModal`, `LinkedDevicesModal` + rebuild WASM (`src-ui/dist`). | `crates/p2p-core/src/crypto/mod.rs`<br>`crates/p2p-core/src/group_sync.rs`<br>`crates/p2p-core/src/mailbox.rs`<br>`crates/p2p-core/src/store/migrations/0003_groups_and_devices.sql`<br>`crates/p2p-core/tests/phase11_groups_sync.rs`<br>`src-ui/src/components/{chat,modals,sidebar}.rs` |

---

### 🔵 Đợt 2 — `783c181` (`2026-12-10 16:30:23 +07:00`)
> **Mục tiêu:** Hoàn thiện lớp Desktop Shell (`src-tauri`), Giao diện WASM (`src-ui`), Logging, System Tray, Profile đa instance và đóng gói MVP (Giai đoạn 6, 7, 8).
> **Quy mô:** `41 files changed` · `+8,947 insertions` · `-183 deletions`

| Giai đoạn | Tính năng / Thay đổi chính | Tệp mã nguồn trọng tâm |
| :--- | :--- | :--- |
| **GĐ 6 — `src-tauri` Backend & IPC** | • 22 lệnh IPC (tách `*_impl` để integration test không cần GUI), xác thực đường dẫn từ chối symlink.<br>• `ProgressThrottler` giới hạn 10 Hz + tính tốc độ EMA (`alpha = 0.2`) và ETA.<br>• Đồng bộ `Language::System`, `auto_accept_max_bytes = 0` cho peer `Verified`, đếm tin chưa đọc.<br>• CSP chặt + capabilities tối thiểu (không cấp `fs:` cho webview). | `src-tauri/src/commands.rs`<br>`src-tauri/src/events.rs`<br>`src-tauri/src/state.rs`<br>`src-tauri/tests/commands_integration.rs` |
| **GĐ 7 — `src-ui` Leptos 0.8 WASM** | • Cầu nối `wasm-bindgen` ↔ `window.__TAURI__`, chọn tệp qua `plugin:dialog\|open` và `tauri://drag-drop` (Zero-OOM).<br>• Đầy đủ màn hình: Onboarding pairing, Chat + banner offline + phân trang + retry `Failed`, `TransferTray`, các modal Pairing/Ticket/QR/Safety Number/Settings.<br>• Giao diện tối dùng CSS variables, đa ngôn ngữ `vi`/`en` đầy đủ. | `src-ui/src/ipc.rs`<br>`src-ui/src/state.rs`<br>`src-ui/src/components/*`<br>`src-ui/src/i18n/{mod,vi,en}.rs`<br>`src-ui/styles.css` |
| **GĐ 8 — Hoàn thiện & Đóng gói** | • Log xoay vòng hằng ngày (`tracing-appender`) + lệnh **Xuất log chẩn đoán** tự động che ticket, hex dài, đường dẫn user.<br>• Tự dọn tệp `.rustp2p-*.part` mồ côi khi khởi động.<br>• System Tray (`Open RustP2P` / `Quit`, ẩn xuống khay khi đóng cửa sổ).<br>• Hỗ trợ biến `RUSTP2P_PROFILE` chạy nhiều instance song song trên 1 máy (Alice/Bob). | `src-tauri/src/logging.rs`<br>`src-tauri/src/tray.rs`<br>`crates/p2p-core/src/identity.rs`<br>`README.md` |

---

### 🟣 Đợt 1 — `61363a9` (`2026-12-10 00:03:49 +07:00`)
> **Mục tiêu:** Khởi tạo môi trường Rust Workspace, lõi dùng chung `shared` và toàn bộ nhân P2P `p2p-core` (Giai đoạn 0 → 5).
> **Quy mô:** `48 files changed` · `+16,204 insertions`

| Giai đoạn | Tính năng / Thay đổi chính | Tệp mã nguồn trọng tâm |
| :--- | :--- | :--- |
| **GĐ 0–1 — Workspace & `shared`** | • Ghim cứng phiên bản toàn workspace (`Cargo.toml`), bật `deny(clippy::unwrap_used, clippy::expect_used)` và `deny.toml`.<br>• `HlcClock` kẹp độ lệch tương lai, công thức Safety Number 30 số (SHA-256 × 5200 vòng), `PairingTicket`, wire protocol `postcard`, giới hạn chống DoS. | `Cargo.toml`, `deny.toml`<br>`crates/shared/src/{hlc,ids,limits,safety,ui_types,wire}.rs` |
| **GĐ 2 — Danh tính & Lưu trữ** | • `LocalIdentity` (Ed25519), `SecretStore` 3 chế độ (`OsKeyringStore`, `EncryptedFileSecretStore` Argon2id + XChaCha20-Poly1305, `InMemorySecretStore`).<br>• `Store` bọc SQLCipher (`bundled-sqlcipher-vendored-openssl`, WAL, `spawn_blocking`) + migration `0001_init.sql`. | `crates/p2p-core/src/identity.rs`<br>`crates/p2p-core/src/store/mod.rs`<br>`crates/p2p-core/src/store/migrations/0001_init.sql` |
| **GĐ 3 — Mạng P2P (`iroh 1.6.0`)** | • Một kết nối QUIC `/rustp2p/1` mỗi cặp peer (`presets::N0` + `iroh-mdns-address-lookup`), ưu tiên stream Control (`100`) > File (`0`).<br>• Session Manager có reconnect backoff, phân xử kết nối trùng (`local_id < remote_id`), ủy quyền danh bạ + Pairing Ticket dùng 1 lần. | `crates/p2p-core/src/net/{endpoint,session,codec,priority}.rs`<br>`crates/p2p-core/src/trust.rs`<br>`crates/p2p-core/tests/phase3_network.rs` |
| **GĐ 4 — Chat 1-1 Offline-first** | • Ghi nguyên tử `messages` + `outbox` trong 1 transaction SQLite, xả theo `seq ASC`, backoff 1s..60s, idempotent `Ack::Delivered` / `Read`, phân trang 4 chiều. | `crates/p2p-core/src/chat/{service,outbox}.rs`<br>`crates/p2p-core/tests/phase4_chat.rs` |
| **GĐ 5 — Engine Truyền tệp Zero-OOM** | • Đọc/ghi luồng `64 KiB`, băm SHA-256 từng block `1 MiB` + toàn tệp, resume mức block, tệp `.part` + đổi tên nguyên tử, chống path traversal, `Semaphore(3)` song song, `FaultyStream` test đứt mạng. | `crates/p2p-core/src/files/{sender,receiver,state,hashing,sanitize}.rs`<br>`crates/p2p-core/src/testing/faulty_stream.rs`<br>`crates/p2p-core/tests/phase5_files.rs` |

---

## 4. Thay đổi Phụ thuộc & Lược đồ Cơ sở dữ liệu

### Tiến hóa Lược đồ SQLCipher
| Migration | Thời điểm | Nội dung thay đổi |
| :--- | :--- | :--- |
| `0001_init.sql` | Đợt 1 (`61363a9`) | Khởi tạo các bảng cốt lõi: danh bạ (`peers`), tin nhắn (`messages`), hàng đợi gửi (`outbox`), phiên truyền tệp (`transfers`), block đã xác minh (`transfer_blocks`), cài đặt (`settings`). |
| `0002_transfer_groups.sql` | Đợt 3 (`653fe45`) | Bổ sung `batch_id BLOB`, `relative_path TEXT` và chỉ mục `idx_transfers_batch` vào bảng `transfers` phục vụ truyền thư mục & gửi nhiều người. |
| `0003_groups_and_devices.sql` | Đợt 3 (`653fe45`) | Thêm 6 bảng mới: `devices`, `groups`, `group_members`, `group_messages`, `crypto_sessions`, `sync_events` phục vụ Chat nhóm E2EE & Đồng bộ đa thiết bị. |

### Phụ thuộc Ghim Chính theo Đợt
| Nhóm | Crate đã ghim | Đợt thêm |
| :--- | :--- | :--- |
| **Mạng & Async** | `tokio =1.54.1`, `tokio-util =0.7.20`, `iroh =1.6.0`, `iroh-mdns-address-lookup =0.6.1` | Đợt 1 |
| **Lưu trữ & Bảo mật lõi** | `rusqlite =0.43.0` (SQLCipher), `keyring =4.2.0`, `ed25519-dalek =3.0.0`, `argon2 =0.6.0`, `chacha20poly1305 =0.11.0`, `zeroize =1.9.2` | Đợt 1 |
| **Desktop & UI** | `tauri =2.13.0`, `tauri-plugin-dialog =2.9.0`, `leptos =0.8.23`, `wasm-bindgen =0.2.130`, `tracing-appender =0.2.5` | Đợt 2 |
| **Cập nhật & E2EE Nhóm** | `tauri-plugin-updater =2.12.0`, `tauri-plugin-process =2.3.1`, `x25519-dalek =3.0.0`, `hkdf =0.13.0`, `hmac =0.13.0` | Đợt 3 |

---

## 5. Ma trận Kiểm thử & Quy trình Xây dựng (Build / CI)

### Bộ Kiểm thử Tự động
| Bộ kiểm thử | Tệp | Phạm vi xác minh |
| :--- | :--- | :--- |
| **Unit & Property tests** | `crates/shared`, `crates/p2p-core`, `src-tauri`, `src-ui` | HLC, Safety Number, Wire codec, SQLCipher, Double Ratchet, Sender Keys, Updater policy, i18n, Format |
| **Phase 3 — Network** | `crates/p2p-core/tests/phase3_network.rs` | Kết nối QUIC, phân xử trùng, pairing ticket, ủy quyền danh bạ, và LAN Nearby 1 chạm không cần ticket (bật/tắt công tắc, trạng thái `Unverified`, khớp Safety Number) |
| **Phase 4 — Chat** | `crates/p2p-core/tests/phase4_chat.rs` | Outbox bền vững, gửi lại khi online, idempotent Ack, phân trang |
| **Phase 5 — Files** | `crates/p2p-core/tests/phase5_files.rs` | Truyền tệp 50–100 MiB Zero-OOM, `FaultyStream` resume theo block, độ trễ chat p95 ≤ 200 ms |
| **Phase 6 — Tauri IPC** | `src-tauri/tests/commands_integration.rs` | 22+ lệnh IPC chạy trực tiếp trên 2 `Node` thật, kiểm tra CSP & capabilities |
| **Phase 9 — Transfers** | `crates/p2p-core/tests/phase9_transfers.rs` | Giới hạn băng thông (±15%), fan-out 3 node, truyền thư mục lồng nhau |
| **Phase 11 — Groups & Sync** | `crates/p2p-core/tests/phase11_groups_sync.rs` | Đồng bộ 2 thiết bị, bền vững khóa qua restart, chat nhóm 3 thành viên offline-first, chat nhóm 3 node P2P trực tiếp hình sao không mailbox, kiểm chứng mailbox không chứa plaintext |
| **Mailbox Server E2E** | `crates/mailbox-server/tests/e2e_mailbox.rs` | 3 node hoàn toàn offline tạo nhóm, trao đổi chứng chỉ và chat E2EE qua HTTP Mailbox Server + SQLite; kiểm chứng mã mời ngắn 6 số (E2E pairing, zero-plaintext trong `mailbox.db`, burn-after-read, rate limit 429) |

### Mã mời ngắn 6 chữ số (Short 6-Digit Pairing Code — 2026-12-12)
- **Mục tiêu:** Cho phép 2 người ở xa kết bạn nhanh qua điện thoại / Zalo / SMS bằng mã 6 số ngắn gọn (`482-915`) thay vì copy chuỗi `rp2p1...` dài, mà **không đánh đổi bảo mật zero-knowledge** của Mailbox Server.
- **Mailbox Server (`crates/mailbox-server/src/lib.rs`):**
  - Bổ sung bảng SQLite `short_invites (code, salt, nonce, ciphertext, expires_at_ms)` chỉ lưu bản mã mờ đục.
  - Bổ sung API `POST /v1/invites` (giới hạn TTL `60..=600s`, từ chối ghi đè mã đang hoạt động với `409 Conflict`) và `GET /v1/invites/:code` (**burn-after-read** — xóa ngay dòng khỏi SQLite sau lần lấy thành công đầu tiên).
  - Bổ sung bộ giới hạn tốc độ chống đoán vét cạn theo IP (`10 lần sai / 60 giây` → trả HTTP `429 Too Many Requests`).
- **Lõi P2P & Mã hóa (`crates/p2p-core/src/mailbox.rs`, `lib.rs`, `crates/shared/src/ui_types.rs`):**
  - Bổ sung `ShortInviteInfo`, `UntrustedMailbox::publish_short_invite` / `claim_short_invite` (triển khai trên cả `InMemoryMailbox` và `HttpMailbox`).
  - Mã hóa `PairingTicket` cục bộ bằng **Argon2id** (`32 MiB`, `2` vòng lặp, salt ngẫu nhiên 16 byte) + **XChaCha20-Poly1305** (nonce 24 byte, AAD gắn với mã 6 số) — **0 phụ thuộc crate mới**.
  - Bổ sung `Node::create_short_invite` (TTL mặc định 5 phút, định dạng `XXX-XXX`) và `Node::add_contact_from_short_code` (tự chuẩn hóa bỏ dấu `-`/khoảng trắng, giải mã ticket và gọi luồng ghép đôi `PairingRequest` + Safety Number như bình thường).
- **IPC & UI (`src-tauri`, `src-ui`):**
  - Thêm lệnh IPC `create_short_invite` & `add_contact_from_short_code`.
  - Trong `MyTicketModal`: thêm khung **Tạo mã 6 số (5 phút)** hiển thị mã lớn dễ đọc (`XXX-XXX`) + nút Sao chép.
  - Trong `AddContactModal`: tự động nhận diện người dùng nhập mã 6 số (`482-915` / `482915`) hay chuỗi `rp2p1...` ngay trên cùng một ô nhập (đầy đủ i18n `vi`/`en`).

### Vá lỗi Bảo mật CI (`cargo audit` — 2026-12-12)
- **Nâng cấp `serde_json` (`Cargo.toml`, `Cargo.lock`):** Ghim `serde_json = "=1.0.157"` (từ `1.0.154`) xử lý triệt để 3 lỗ hổng `RUSTSEC-2026-0649`, `RUSTSEC-2026-0650`, `RUSTSEC-2026-0659`.
- **Loại bỏ hoàn toàn `zip 4.6.1` khỏi cây phụ thuộc (`Cargo.toml`, `Cargo.lock`):** Cấu hình `tauri-plugin-updater = { version = "=2.12.0", default-features = false, features = ["rustls-tls", "system-proxy"] }` (tắt feature `zip` vốn chỉ dùng cho bản cập nhật `.zip` cũ, trong khi Tauri v2 dùng `.tar.gz`/NSIS), loại bỏ toàn bộ 6 lỗ hổng bảo mật (`RUSTSEC-2026-0367`, `0368`, `0369` Critical 9.1, `0429`, `0545`, `0548`) → đưa số lỗ hổng `cargo audit` từ **9 về 0**.

### Gói Nâng cấp Quality of Life (Top 5 QoL Pack — 2026-12-12)
- **Chat mượt hằng ngày (`src-ui/src/format.rs`, `chat.rs`, `styles.css`):**
  - Hiển thị giờ gửi (`HH:MM` theo múi giờ cục bộ) và vạch phân tách ngày (`YYYY-MM-DD`) giữa các ngày khác nhau.
  - Tự động cuộn thông minh (*Smart Auto-scroll*) khi có tin mới hoặc đổi hội thoại, kèm nút nổi **Xuống cuối ↓** khi đang đọc tin cũ.
  - Trả lời trích dẫn (`reply_to` có thanh xem trước phía trên ô nhập & khung trích dẫn `.reply-quote` trong bong bóng tin) và nút **Sao chép** nhanh nội dung tin nhắn.
- **Truyền tệp không ma sát (`p2p-core`, `src-tauri`, `transfer_tray.rs`, `app.rs`):**
  - Công tắc **Tự nhận tệp** (`set_contact_auto_accept`) ngay trên header hội thoại 1-1.
  - **Auto-Resume** (`auto_resume_peer_transfers_inner`, cấu hình qua `settings.auto_resume_transfers`) tự nối lại các phiên truyền bị gián đoạn khi peer kết nối lại (`SessionState::Ready`).
  - Lớp phủ kéo-thả toàn cửa sổ (`.drop-overlay`) khi kéo tệp/thư mục vào cửa sổ (`tauri://drag-enter` / `drag-leave` / `drag-drop`).
  - Nút **Mở tệp** (`open_transfer_file`, xác thực chặt theo `transfer_id` trong SQLite) ngay cạnh **Mở thư mục** khi truyền xong.
- **Tích hợp Desktop & Phím tắt (`tauri-plugin-notification = 2.8.1`, `app.rs`, `modals.rs`):**
  - Thông báo hệ thống native (bật/tắt trong Cài đặt qua `settings.notifications_enabled`) khi có tin nhắn/tệp/tin nhóm mới lúc cửa sổ đang ẩn hoặc không focus.
  - Chủ đề **Tối / Sáng / Theo hệ điều hành** (`Theme::Dark | Light | System` qua `[data-theme="light"]` và `matchMedia`).
  - Phím tắt toàn cục: **`Ctrl+K`** (Quick Search chuyển nhanh liên hệ/nhóm), **`Ctrl+,`** (mở Cài đặt), **`Esc`** (đóng modal).

### Vấn đề gặp phải & Cách khắc phục (Đợt triển khai QoL, Vá CI & Mã mời 6 số — 2026-12-12)
| Vấn đề gặp phải | Nguyên nhân | Cách khắc phục |
| :--- | :--- | :--- |
| **CI `Security Audit & Trunk Build` lỗi (`9 vulnerabilities found`)** | `Cargo.lock` chứa `serde_json 1.0.154` (3 CVE) và `zip 4.6.1` (6 CVE, kéo theo bởi default feature `zip` của `tauri-plugin-updater`). | Nâng `serde_json = "=1.0.157"` và chuyển `tauri-plugin-updater` sang `default-features = false, features = ["rustls-tls", "system-proxy"]`, xóa sạch `zip` khỏi `Cargo.lock`. |
| **Lỗi biên dịch `rand::RngExt` (`no method named random_range`)** | `rand 0.10.4` tách `random_range` sang trait `rand::RngExt`. | Import bổ sung `use rand::{Rng, RngExt};` trong `crates/p2p-core/src/mailbox.rs`. |
| **Cảnh báo `clippy::type_complexity` với `-D warnings`** | Trả về tuple 4 phần tử trong `claim_short_invite` và tuple 3 phần tử từ `encrypt_ticket_with_short_code`. | Map trực tiếp sang `ShortInviteDto` trong SQLite `query_row` và tách struct `EncryptedShortInvite`. |
| **Mở `http://127.0.0.1:8787` trên trình duyệt trả `not found`** | `rustp2p-mailbox` là HTTP API server (chỉ lắng nghe `/health`, `/v1/invites`, `/v1/mailbox/...`, `/v1/certs/...`), không có trang HTML tại `/`. | Dùng `GET /health` để kiểm tra server sống và nhập URL gốc vào `Settings.mailbox_url` (hoặc `RUSTP2P_MAILBOX_URL`) của `rustp2p-desktop.exe`. |
| **`os error 32` khi build `rustp2p-desktop`** (`WebView2Loader.dll` bị khóa) | 3 tiến trình `rustp2p-desktop.exe` đang chạy song song để test cục bộ nên giữ khóa file trong `target/debug/`. | Không tắt ngang tiến trình người dùng đang test; chạy `trunk build --release` (`src-ui/dist`) và kiểm chứng `clippy`/`test` toàn bộ cho `shared`, `p2p-core`, `mailbox-server`, `src-ui`. Khi đóng các cửa sổ app thì chạy lại `cargo build -p mailbox-server -p rustp2p-desktop`. |
| **`os error 112` (hết dung lượng ổ C)** khi thử tách `target-check` | Tạo thư mục `target-check` song song nhân đôi dung lượng artifact Rust (~vài GB). | Hủy tác vụ và xóa ngay `target-check` (giải phóng còn trống 7.52 GB), dùng lại `target` sẵn có. |
| **Chuyển đường dẫn workspace (`Schedule Core` → `Schedule_Core`)** | Thư mục gốc đổi tên để bỏ dấu cách cho MinGW `windres`. | Cập nhật toàn bộ thao tác build/test và đường dẫn tài liệu sang `Schedule_Core`. |
| **Giữ kích thước gói WASM gọn nhẹ** | Lắng nghe `tauri://drag-enter` / `drag-leave` không cần kéo `serde_json` vào `src-ui`; cần thêm vài feature DOM cho `Theme` & phím tắt. | Dùng `EmptyPayload {}` nhẹ thay vì `serde_json::Value` trong `src-ui/src/state.rs`, chỉ bổ sung 4 feature `web-sys` tối thiểu (`Document`, `Element`, `EventTarget`, `MediaQueryList`). |

### Lệnh Kiểm tra & Đóng gói Chuẩn
```powershell
# 1. Định dạng & Lint (Native + WASM)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p shared -p src-ui --target wasm32-unknown-unknown -- -D warnings

# 2. Chạy toàn bộ test workspace
cargo test --workspace

# 3. Build giao diện WASM & Đóng gói Desktop
cd src-ui; trunk build --release; cd ..
cargo tauri build
```

> **Lưu ý phát hành (GĐ 10):** Trước khi tạo tag release `v*.*.*` cho `.github/workflows/release.yml`, cần chạy `cargo tauri signer generate` để điền `plugins.updater.pubkey` vào `src-tauri/tauri.conf.json` và thiết lập GitHub Secrets (`TAURI_SIGNING_PRIVATE_KEY`, `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`, cùng chứng chỉ ký mã OS nếu triển khai thương mại).
