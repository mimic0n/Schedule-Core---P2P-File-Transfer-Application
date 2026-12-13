# ĐẶC TẢ HỆ THỐNG (SYSTEM SPECIFICATION) — RustP2P v2

| Thông tin | Chi tiết |
| :--- | :--- |
| **Tên hệ thống** | **RustP2P v2** (`io.rustp2p.desktop`) |
| **Phiên bản phần mềm** | `0.1.0` (Hoàn thiện GĐ 0–11, Untrusted HTTP Mailbox, LAN Nearby, Mã mời 6 số, QoL Pack) |
| **Ngày lập đặc tả** | `2026-12-13` |
| **Ngôn ngữ & Nền tảng** | 100% Rust (Edition `2024`, MSRV `1.85`, không viết JavaScript/TypeScript thủ công) |
| **Hệ điều hành mục tiêu** | Windows, Linux, macOS (Desktop) + Server độc lập (`rustp2p-mailbox`) |
| **Giấy phép** | `MIT OR Apache-2.0` |

---

## 1. Tổng quan Hệ thống

### 1.1 Mục tiêu & Phạm vi
**RustP2P v2** là hệ thống nhắn tin và truyền tệp dung lượng lớn ngang hàng (Peer-to-Peer) đa nền tảng cho máy tính để bàn, được thiết kế theo triết lý:
- **Offline-first:** Tin nhắn 1-1, chat nhóm E2EE và trạng thái đồng bộ đa thiết bị được lưu bền vững trước khi gửi; tự động phân phối lại khi đối tác trực tuyến hoặc thông qua máy chủ hộp thư mù (*Untrusted HTTP Mailbox Server*).
- **Zero-OOM (Bộ nhớ hằng số):** Toàn bộ quy trình băm, đọc, truyền và ghi tệp lớn (hàng chục GiB) hoặc thư mục nhiều tệp chỉ sử dụng bộ đệm luồng cố định `64 KiB`, không nạp tệp vào RAM ở cả lõi Rust lẫn giao diện WebAssembly.
- **Bảo mật mặc định (Secure by Default):** Kết nối QUIC mã hóa TLS 1.3 định danh bằng Ed25519; chỉ thiết bị trong danh bạ mới được thiết lập phiên; xác minh chống MITM bằng Safety Number 30 chữ số; mã hóa đầu cuối tầng ứng dụng (Double Ratchet + Sender Keys) cho chat nhóm và đồng bộ đa thiết bị; cơ sở dữ liệu mã hóa bằng SQLCipher; khóa mật mã lưu trong OS Keyring.
- **Thuần Rust (100% Rust Stack):** Từ lõi mạng P2P (`p2p-core`), máy chủ trung gian (`mailbox-server`), vỏ desktop (`src-tauri`) đến giao diện người dùng (`src-ui` dùng Leptos 0.8 CSR biên dịch sang `wasm32-unknown-unknown`).

### 1.2 Công nghệ cốt lõi (Phiên bản ghim trong `Cargo.toml`)
| Lớp | Thành phần | Công nghệ / Crate chính |
| :--- | :--- | :--- |
| **Mạng P2P & Async** | Truyền tải QUIC, NAT traversal, mDNS | `iroh =1.6.0`, `iroh-mdns-address-lookup =0.6.1`, `tokio =1.54.1`, `tokio-util =0.7.20` |
| **Mật mã học** | Định danh, E2EE, KDF, AEAD, Băm | `ed25519-dalek =3.0.0`, `x25519-dalek =3.0.0`, `chacha20poly1305 =0.11.0`, `argon2 =0.6.0`, `hkdf =0.13.0`, `hmac =0.13.0`, `sha2 =0.11.3`, `zeroize =1.9.2` |
| **Lưu trữ & Khóa** | CSDL mã hóa, Migration, OS Keyring | `rusqlite =0.43.0` (`bundled-sqlcipher-vendored-openssl`), `rusqlite_migration =2.9.0`, `keyring =4.2.0` |
| **Tuần tự hóa** | Wire protocol, JSON, QR SVG | `postcard =1.2.0`, `serde =1.0.230`, `serde_json =1.0.157`, `data-encoding =2.11.1`, `qrcode =0.15.0`, `uuid =1.29.3` (v7) |
| **Desktop Shell** | IPC, Dialog, Notification, Tray, Updater | `tauri =2.13.0`, `tauri-plugin-dialog =2.9.0`, `tauri-plugin-notification =2.8.1`, `tauri-plugin-process =2.3.1`, `tauri-plugin-updater =2.12.0` |
| **Giao diện (UI)** | Reactive CSR → WebAssembly | `leptos =0.8.23`, `wasm-bindgen =0.2.130`, `web-sys =0.3.107`, `serde-wasm-bindgen =0.6.5` |
| **Quan sát & Kiểm thử** | Log xoay vòng, Property testing | `tracing =0.1.44`, `tracing-appender =0.2.5`, `thiserror =2.0.21`, `proptest =1.12.0` |

### 1.3 Mô hình Mối đe dọa (Threat Model)
- **Trong phạm vi bảo vệ:**
  - Chống nghe lén và giả mạo trên đường truyền (QUIC + TLS 1.3 xác thực Ed25519 + E2EE tầng ứng dụng).
  - Chống tấn công xen giữa (MITM) khi kết bạn qua Safety Number 30 chữ số / QR SVG.
  - Chống lộ nội dung tin nhắn, tên nhóm, danh sách thành viên và ticket trên Untrusted Mailbox Server (server chỉ lưu bản mã đục và chứng chỉ công khai).
  - Chống đọc trộm CSDL cục bộ khi máy tắt (SQLCipher 256-bit, khóa lưu trong OS Keyring hoặc tệp mã hóa Argon2id + XChaCha20-Poly1305).
  - Chống DoS bằng giới hạn kích thước frame trước khi cấp phát bộ nhớ, giới hạn băng thông, giới hạn rate-limit đoán mã mời 6 số.
  - Chống Path Traversal và Symlink Attack khi truyền/nhận tệp và thư mục.
- **Ngoài phạm vi bảo vệ:**
  - Thiết bị đầu cuối đã bị chiếm quyền kiểm soát (compromised host / keylogger / malware có quyền đọc bộ nhớ tiến trình).
  - Che giấu siêu dữ liệu mạng (IP, thời điểm và cặp thiết bị đang kết nối) trước máy chủ relay của `iroh` hoặc máy chủ Mailbox.

---

## 2. Kiến trúc Tổng thể

### 2.1 Sơ đồ Kiến trúc Phân lớp
```mermaid
flowchart TD
    subgraph DesktopApp["Ứng dụng Desktop (rustp2p-desktop)"]
        UI["src-ui (Leptos 0.8 CSR → WASM)\nApp · Sidebar · ChatPane · TransferTray · 10 Modals · i18n (vi/en)"]
        IPC["Tauri v2 IPC (41 Commands) & Events (12 Events, 10 Hz EMA Throttle)\nCSP chặt · Capabilities tối thiểu (không có fs:)"]
        TAURI["src-tauri (Desktop Shell)\nAppState · Commands · EventBridge · Tray · Rotating Logs · Updater"]
        CORE["crates/p2p-core (Headless P2P Engine)\nNode · Identity/SecretStore · Net(iroh QUIC + mDNS)\nChat/Outbox · Files(Zero-OOM, Folder, Bandwidth)\nCrypto(Double Ratchet + Sender Keys) · GroupSync · HttpMailbox · Store"]
    end

    SHARED["crates/shared (Runtime-agnostic, tương thích WASM)\nids · hlc · limits · safety · wire · ui_types"]
    SQLCIPHER[("SQLCipher DB\nrustp2p.db (WAL, 13 bảng)")]
    KEYRING[("OS Keyring /\nEncryptedFileSecretStore")]
    MAILBOX["crates/mailbox-server (rustp2p-mailbox)\nHTTP/1.1 + SQLite WAL (mailbox.db)\nEnvelopes · DeviceCerts · ShortInvites"]
    PEERS(("Các Peer khác\nQUIC /rustp2p/1\nDirect · LAN (mDNS) · Relay"))

    UI <--> IPC <--> TAURI --> CORE
    UI -.-> SHARED
    TAURI -.-> SHARED
    CORE -.-> SHARED
    CORE <--> SQLCIPHER
    CORE <--> KEYRING
    CORE <-->|"HTTP/1.1 (Ciphertext E2EE)"| MAILBOX
    CORE <-->|"QUIC TLS 1.3"| PEERS
```

### 2.2 Cấu trúc Workspace & Ranh giới Phụ thuộc
Workspace gồm 5 thành viên khai báo tại `Cargo.toml`:
1. **`crates/shared`**: Khối nền tảng không phụ thuộc `tokio`, `iroh`, `rusqlite` hay API hệ điều hành; biên dịch được cho cả native và `wasm32-unknown-unknown`. Chứa toàn bộ kiểu định danh, HLC, hằng số giới hạn, công thức Safety Number, giao thức dây (`wire.rs`) và DTO giao diện (`ui_types.rs`).
2. **`crates/p2p-core`**: Động cơ P2P headless (`Node`), độc lập hoàn toàn với GUI/Tauri. Quản lý vòng đời kết nối, bảo mật, lưu trữ SQLCipher, truyền tệp, chat 1-1, chat nhóm E2EE, đồng bộ đa thiết bị và giao tiếp Mailbox.
3. **`crates/mailbox-server`**: Máy chủ HTTP/1.1 độc lập (`rustp2p-mailbox`) xây dựng trực tiếp trên `tokio::net::TcpListener` và `rusqlite` (SQLite WAL), không phụ thuộc framework web ngoài, làm kho trung chuyển mù cho gói tin E2EE, `DeviceCertificate` và mã mời ngắn 6 số.
4. **`src-tauri`**: Vỏ ứng dụng desktop (`rustp2p-desktop`) cầu nối `p2p-core` với WebView thông qua 41 Tauri IPC commands và 12 Tauri events; quản lý System Tray, logging xoay vòng, hồ sơ đa phiên bản (`RUSTP2P_PROFILE`) và auto-updater. Mặc định bật feature `custom-protocol` để nhúng trực tiếp `src-ui/dist`.
5. **`src-ui`**: Giao diện Leptos 0.8 CSR biên dịch sang WASM qua `trunk`, giao tiếp với `src-tauri` trực tiếp qua `wasm-bindgen` gọi `window.__TAURI__.core.invoke` và `window.__TAURI__.event.listen`.

### 2.3 Kiến trúc Động cơ `Node` & Các Vòng lặp Nền
Khi khởi chạy (`Node::start` hoặc `Node::start_with_secrets`), `Node` quản lý trạng thái chia sẻ trong `Arc<NodeInner>` và chạy song song các tác vụ bất đồng bộ quản lý hủy bằng `CancellationToken`:
1. **Per-contact Session Tasks (`spawn_peer_session`)**: Mỗi liên hệ trong danh bạ có một state machine phiên riêng (`Disconnected → Connecting → Handshaking → Ready / Backoff`).
2. **`run_accept_loop`**: Lắng nghe kết nối QUIC đến, phân loại giữa peer đã kết bạn (handshake bình thường) và yêu cầu kết bạn mới (Pairing Ticket hoặc LAN Nearby).
3. **`run_session_event_loop`**: Điều phối toàn bộ sự kiện mạng vào `ChatService`, `Files`, `GroupSyncService`, kích hoạt `auto_resume_peer_transfers_inner` khi peer chuyển sang `Ready`, và phát `NodeEvent` ra lớp trên (kênh sức chứa `256`).
4. **`run_outbox_retry_loop`**: Chu kỳ `1 giây`, kiểm tra và xả hàng đợi tin nhắn đến hạn thử lại cho các peer đang `Ready`.
5. **`run_mailbox_sync_loop`**: Chu kỳ `3 giây`; mỗi 10 nhịp (`30 giây`) tự đăng tải `DeviceCertificate` lên Mailbox, xả `pending_inner_e2ee` và gọi `sync_from_mailbox`.
6. **`run_mdns_nearby_loop`** *(khi bật mDNS)*: Lắng nghe `MdnsAddressLookup::subscribe()`, lọc các thiết bị quảng bá `UserData` tiền tố `"rp2p:"` chưa có trong danh bạ để cập nhật danh sách LAN Nearby.

---

## 3. Đặc tả Yêu cầu Chức năng (Functional Requirements)

### 3.1 Danh tính, Quản lý Khóa & Xác minh
- **FR-ID-01 (Tách danh tính Tài khoản & Thiết bị):**
  - `DeviceId` (`PeerId`, 32 byte): khóa công khai Ed25519 của thiết bị (trùng `iroh::EndpointId`).
  - `AccountId` (32 byte): khóa công khai Ed25519 gốc của tài khoản người dùng dùng để ký `DeviceCertificate` (hạn mặc định 365 ngày) và `DeviceRevocation`.
  - `DeviceX25519Key`: cặp khóa tĩnh X25519 riêng mỗi thiết bị dùng để khởi tạo phiên Double Ratchet.
- **FR-ID-02 (Lưu trữ khóa an toàn 3 chế độ — `SecretStore`):**
  - `OsKeyringStore`: Lưu `identity_ed25519_seed`, `sqlcipher_db_key`, `account_ed25519_key`, `device_x25519_key` vào trình quản lý khóa của hệ điều hành (Windows Credential Manager / macOS Keychain / Linux Secret Service) theo service `rustp2p-desktop` (hoặc tách riêng theo `RUSTP2P_PROFILE`).
  - `EncryptedFileSecretStore`: Dự phòng khi OS Keyring không khả dụng; mã hóa tệp với cấu trúc `b"RP2PK1" || salt(16B) || nonce(24B) || XChaCha20-Poly1305(postcard(BTreeMap))` dẫn xuất khóa qua `Argon2id` và ghi nguyên tử (`.tmp` + `rename`).
  - `InMemorySecretStore`: Lưu trong bộ nhớ phục vụ kiểm thử tự động.
- **FR-ID-03 (Xác minh danh tính bằng Safety Number):**
  - Mọi liên hệ sau khi kết bạn có trạng thái mặc định `TrustLevel::Unverified`.
  - Hai người dùng đối chiếu Safety Number 30 chữ số (chia 6 nhóm × 5 chữ số) hoặc quét mã QR SVG (`rustp2p-sn:v1:<30digits>`). Khi xác nhận trùng khớp, người dùng đánh dấu `TrustLevel::Verified`.

### 3.2 Kết bạn (Pairing) & Khám phá Mạng
- **FR-PAIR-01 (Pairing Ticket dùng 1 lần):**
  - Tạo chuỗi mã hóa `rp2p1<base32-nopad(postcard(PairingTicket))>` (tối đa `2048 B`) kèm mã QR SVG (`>= 200x200`).
  - Mặc định `include_direct_addrs = false` (chỉ gồm `peer_id`, `ticket_id`, `relay_urls`) để tránh lộ địa chỉ IP cá nhân; người dùng có thể bật tùy chọn kèm IP trực tiếp cho mạng LAN không có Internet.
  - Ticket có thời hạn (`expires_in_hours`, mặc định 24 giờ) và chỉ dùng **1 lần duy nhất** (`used = 1` ngay khi xử lý).
- **FR-PAIR-02 (Mã mời ngắn 6 chữ số Zero-Knowledge):**
  - Khi đã cấu hình `mailbox_url`, người dùng tạo mã 6 chữ số định dạng `XXX-XXX` (TTL mặc định `300s`, giới hạn `[60, 600]s`).
  - `PairingTicket` được mã hóa cục bộ bằng **Argon2id + XChaCha20-Poly1305** trước khi tải lên Mailbox Server; người nhận nhập mã 6 số trên cùng ô "Thêm bạn" (tự nhận diện 6 chữ số vs `rp2p1...`).
  - Mailbox Server áp dụng cơ chế **burn-after-read** (xóa ngay sau lần lấy hợp lệ đầu tiên) và giới hạn **10 lần sai / 60 giây / IP** (`429 Too Many Requests`).
- **FR-PAIR-03 (LAN Nearby — Kết bạn 1 chạm trong mạng cục bộ):**
  - Khi `mdns_enabled` và `lan_nearby_enabled` cùng bật, thiết bị quảng bá `rp2p:<display_name>` qua mDNS.
  - Các thiết bị chưa kết bạn trong cùng LAN hiển thị ở mục **Quanh đây (LAN)** kèm Tên + 8 ký tự ID. Bấm **Kết nối** gửi `PairRequest { ticket_id: [0u8; 16] }`.
  - Phía nhận chỉ chấp nhận yêu cầu này khi `lan_nearby_enabled == true` và xác nhận nguồn từ mạng LAN cục bộ; vẫn bắt buộc hiện hộp thoại **Chấp nhận / Từ chối** và lưu ở trạng thái `Unverified`.
- **FR-PAIR-04 (Ủy quyền danh bạ nghiêm ngặt):**
  - Mọi kết nối đến từ `PeerId` không có trong bảng `contacts` và không mang `PairRequest` hợp lệ đều bị ngắt ngay lập tức với `CloseCode::UnknownPeer`.

### 3.3 Nhắn tin 1-1 Offline-First
- **FR-CHAT-01 (Gửi & Hàng đợi Outbox bền vững):**
  - Nội dung tin nhắn dạng plain-text tối đa `16 KiB`, hỗ trợ trả lời trích dẫn (`reply_to: Option<MsgId>`).
  - Trước khi gửi qua mạng, tin nhắn được ghi nguyên tử vào bảng `messages` (`status = Pending`) và `outbox` trong cùng một transaction SQLCipher.
- **FR-CHAT-02 (Đồng hồ logic lai HLC chống giả mạo thời gian):**
  - Mỗi tin nhắn gắn dấu thời gian `Hlc { wall_ms, counter }` đơn điệu tuyệt đối (khôi phục từ `store.max_hlc()` khi khởi động).
  - Khi nhận tin có `remote.wall_ms > now_ms + 5 phút`, độ lệch tương lai bị kẹp (`clamped = true`) về `now_ms + 5 phút` để tránh tin nhắn bị ghim vĩnh viễn ở cuối hội thoại.
- **FR-CHAT-03 (Xả hàng đợi, Xác nhận & Chống trùng):**
  - `Outbox` xả tuần tự theo `seq ASC`, tối đa `8` tin in-flight mỗi peer, backoff mũ `1s → 60s`, tối đa `20` lần thử; vượt ngưỡng chuyển sang `Failed` (người dùng có thể bấm **Thử lại**).
  - Xử lý tin đến idempotent theo khóa `UNIQUE(peer_id, msg_id)`: tin trùng không tạo bản ghi mới nhưng vẫn phản hồi `Ack::Delivered`.
  - Chuyển trạng thái đơn điệu: `Pending → Sent → Delivered → Read` (không bao giờ hạ từ `Read` về `Delivered`).
- **FR-CHAT-04 (Phân trang & Đếm chưa đọc):**
  - Tải lịch sử tin nhắn theo trang (`PAGE_SIZE = 50`, giới hạn API `[1, 200]`) sắp xếp theo `(hlc_wall_ms, hlc_counter)`; hỗ trợ đánh dấu đã đọc (`mark_read`) đồng loạt tới `up_to_msg_id`.

### 3.4 Truyền Tệp Dung lượng lớn Zero-OOM, Thư mục & Đa người nhận
- **FR-FILE-01 (Kiến trúc luồng 64 KiB & Xác thực 2 tầng):**
  - Toàn bộ thao tác băm SHA-256 và đọc/ghi tệp sử dụng bộ đệm cố định `64 KiB` (`FILE_WRITE_CHUNK`).
  - Tệp được chia thành các block `1 MiB` (`FILE_BLOCK_SIZE`); mỗi block đi kèm mã băm SHA-256 riêng (`BlockHeader.sha256`), và toàn bộ tệp được kiểm tra SHA-256 tổng trước khi hoàn tất.
  - Phía gửi kiểm tra tệp nguồn không thay đổi giữa chừng (`verify_source_unchanged`: kiểm tra `size`, nếu `mtime` đổi sẽ băm lại so khớp SHA-256; nếu khác hủy với `CancelReason::SourceModified`).
- **FR-FILE-02 (Vòng đời phiên truyền & Resume mức block):**
  - Máy trạng thái: `Preparing → Offered → (Rejected | Accepted) → Transferring ⇄ Paused → Verifying → (Completed | Failed | Cancelled)` (hỗ trợ retry từ `Failed`).
  - Phía nhận ghi dữ liệu vào tệp tạm `.rustp2p-<hex(transfer_id)>.part` trong cùng thư mục đích, cập nhật các khoảng block đã xác thực (`transfer_blocks`) vào SQLCipher theo lô mỗi `32 block` hoặc `1 giây`.
  - Khi tiếp tục (Resume) hoặc tự nối lại (**Auto-Resume** khi peer `Ready`), phía nhận gửi danh sách `have_blocks` (tối đa `16,384` khoảng); phía gửi chỉ truyền các khoảng còn thiếu (`missing_block_ranges`).
  - Khi xác thực SHA-256 toàn tệp thành công, thực hiện `rename` nguyên tử sang tên đích đã làm sạch.
  - Giới hạn mặc định `3` phiên truyền song song (`Semaphore`, cấu hình được `[1, 32]`), kích thước tệp tối đa mặc định `50 GiB`.
- **FR-FILE-03 (Chống Path Traversal & Dọn tệp mồ côi):**
  - Làm sạch tên tệp (`sanitize_filename`): loại bỏ phân tách đường dẫn, ký tự điều khiển, ký tự cấm Windows (`<>:"|?*`), chặn `.`/`..` và tên thiết bị Windows (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`), cắt `<= 255 B` giữ biên UTF-8, tự thêm hậu tố `(1)..(10000)` nếu trùng tên.
  - Từ chối mọi symlink ở đầu vào (`symlink_metadata`).
  - Tự động dọn các tệp `.rustp2p-*.part` mồ côi cũ hơn `orphan_part_retention_days` (mặc định `7 ngày`) khi khởi động.
- **FR-FILE-04 (Truyền Thư mục & Gửi Đa người nhận):**
  - **Truyền thư mục (`offer_folder`):** Duyệt cây bằng stack tường minh (không đệ quy), bỏ qua symlink lồng nhau, giới hạn độ sâu `32`, tối đa `10,000` tệp, tính `manifest_sha256` (`rustp2p-folder-manifest-v1`), gửi `FolderOffer` rồi các `BatchFileOffer` kèm `batch_id` và `relative_path` đã làm sạch (`<= 1024 B`).
  - **Gửi nhiều người (`send_files_to_peers`):** Gom theo `BatchId`, băm mỗi tệp **1 lần duy nhất** qua `FileHashCache` (tối đa `1024` mục theo `(PathBuf, size, mtime_unix)`) rồi phân phối tới N người nhận.
- **FR-FILE-05 (Giới hạn Băng thông & Tự nhận tệp):**
  - `BandwidthLimiter` sử dụng thuật toán Token Bucket với `AtomicU64` (lock-free fast path khi giá trị `= 0` / không giới hạn; burst tối đa `100 ms`), hỗ trợ hot-reload ngay khi lưu Cài đặt (giới hạn tới `10,000,000 KB/s`).
  - Hỗ trợ bật/tắt **Tự nhận tệp** (`auto_accept_files`) theo từng liên hệ ngay trên thanh tiêu đề hội thoại 1-1.

### 3.5 Chat Nhóm E2EE & Đồng bộ Đa thiết bị
- **FR-GRP-01 (Tạo nhóm & Nhắn tin nhóm E2EE):**
  - Nhóm tối đa `128` thành viên (`MAX_GROUP_MEMBERS`), tên nhóm tối đa `64 B`.
  - Tin nhắn nhóm mã hóa bằng **Sender Keys** (chuỗi khóa đối xứng HMAC-SHA256 + XChaCha20-Poly1305) và ký **Ed25519** bằng khóa thiết bị gửi; gói phân phối khóa `SenderKeyDist` được gửi riêng tới từng thành viên qua kênh **Double Ratchet** (`E2eeEnvelope`).
  - Mỗi khi gửi tin nhóm, hệ thống đính kèm snapshot `SenderKeyDist` tại `chain_index` hiện tại để thành viên bị rớt gói trước đó vẫn giải mã được tin mới mà không lộ khóa các tin quá khứ (Forward Secrecy).
- **FR-GRP-02 (Chuyển tiếp Hình sao & Offline-first):**
  - Trong mô hình kết nối trực tiếp không đầy đủ (ví dụ A kết bạn B và C, nhưng B chưa kết bạn C), thành viên trung gian tự động chuyển tiếp `SenderKeyDist` và `GroupEnvelope` kèm cơ chế chống lặp (`chain_index`, `has_group_message`).
  - Khi thiết bị nhận ngoại tuyến, gói `E2eeEnvelope` được gửi lên Untrusted Mailbox (nếu cấu hình) hoặc lưu hàng đợi `pending_inner_e2ee` / `pending_envelopes` để tự xả khi peer `Ready`.
  - Hỗ trợ gửi tệp/thư mục và kéo-thả trực tiếp trong chat nhóm (fan-out tới toàn bộ thành viên khác trong nhóm).
- **FR-SYNC-01 (Liên kết, Thu hồi & Đồng bộ Đa thiết bị):**
  - Liên kết thiết bị phụ qua `DeviceLinkBundle` (chứa `account_secret` và `primary_cert`), cấp `DeviceCertificate` có chữ ký của `AccountIdentity`.
  - Thu hồi thiết bị qua `DeviceRevocation` có chữ ký: đánh dấu `revoked = 1` trong bảng `devices` và xóa phiên ratchet liên quan.
  - Đồng bộ danh bạ, lịch sử (tối đa 200 tin gần nhất mỗi peer) và trạng thái đã đọc giữa các thiết bị cùng `AccountId` thông qua `SyncEvent` idempotent (chống lặp qua bảng `sync_events`).

### 3.6 Untrusted HTTP Mailbox Server (`crates/mailbox-server`)
- **FR-MB-01:** Chỉ lưu trữ và phân phát các gói `E2eeEnvelope` đã mã hóa (TTL mặc định `7 ngày`, tự dọn khi hết hạn), chứng chỉ công khai `DeviceCertificate`, và bản mã của mã mời ngắn 6 số (`short_invites`).
- **FR-MB-02:** Không có khả năng đọc nội dung tin nhắn, tên nhóm, danh sách thành viên hay nội dung `PairingTicket`.

### 3.7 Tích hợp Desktop, UX/UI & Cập nhật Tự động
- **FR-UI-01:** Đa ngôn ngữ **Tiếng Việt / English / Theo hệ điều hành** (`Language::System | Vi | En`) và 3 chủ đề giao diện **Tối / Sáng / Theo hệ điều hành** (`Theme::Dark | Light | System`).
- **FR-UI-02:** Phím tắt toàn cục `Ctrl+K` (tìm nhanh liên hệ/nhóm), `Ctrl+,` (Cài đặt), `Esc` (đóng modal); kéo-thả tệp/thư mục toàn cửa sổ với lớp phủ trực quan.
- **FR-UI-03:** System Tray chạy nền khi đóng cửa sổ (nếu bật `minimize_to_tray`); thông báo native của hệ điều hành khi cửa sổ đang ẩn/không focus (nếu bật `notifications_enabled`).
- **FR-UI-04:** Hỗ trợ chạy nhiều phiên bản độc lập trên cùng một máy qua biến môi trường `RUSTP2P_PROFILE` (tách riêng thư mục dữ liệu và keyring service).
- **FR-UI-05 (Log chẩn đoán):** Ghi log xoay vòng hằng ngày; tính năng **Xuất log chẩn đoán** tự động che ticket (`[REDACTED_TICKET]`), chuỗi hex ≥ 64 ký tự (`[REDACTED_HEX]`) và đường dẫn thư mục người dùng (`<USER_HOME>`), giới hạn tệp xuất tối đa `2 MiB`.
- **FR-UPD-01 (Cập nhật tự động an toàn):** Kiểm tra và tải bản cập nhật qua HTTPS với xác minh chữ ký **Minisign** (`tauri-plugin-updater`); tự động **chặn khởi động lại** nếu đang có phiên truyền tệp hoạt động (`Preparing | Accepted | Transferring | Verifying`) trừ khi `force = true`; xả WAL và gửi `Bye` trước khi `restart()`.

---

## 4. Đặc tả Giao thức Mạng & Mật mã

### 4.1 Giao thức Vận chuyển QUIC (`crates/p2p-core/src/net/`)
- **ALPN:** `b"/rustp2p/1"` · **Phiên bản giao thức:** `PROTOCOL_VERSION = 1`.
- **Cấu hình vận chuyển QUIC:**
  - `keep_alive_interval = 15s`, `max_idle_timeout = 45s`, `handshake_timeout = 10s`.
  - `STREAM_RECEIVE_WINDOW = 2 MiB`, `CONNECTION_RECEIVE_WINDOW = 8 MiB`, `CONNECTION_SEND_WINDOW = 4 MiB`.
  - Phân loại kết nối (`PeerStatus`): `Lan` (loopback, RFC1918, link-local, IPv6 ULA), `Direct` (IP công cộng trực tiếp), `Relay` (qua máy chủ relay iroh), `Offline`.
- **Ưu tiên Stream:**
  - Byte đầu tiên của mỗi stream QUIC là `StreamKind`: `Control = 0x01`, `File = 0x02`.
  - Độ ưu tiên QUIC (`SendStream::set_priority`): `CONTROL_STREAM_PRIORITY = 100`, `FILE_STREAM_PRIORITY = 0` → đảm bảo tin nhắn không bị nghẽn khi đang truyền tệp bão hòa băng thông.
- **Phân xử kết nối đồng thời (Tie-breaking):** Khi 2 peer dial nhau cùng lúc, bên có `local_id < remote_id` (so sánh byte `EndpointId`) giữ kết nối outgoing và đóng kết nối incoming trùng bằng `CloseCode::Duplicate`.
- **Reconnect Backoff:** `2^min(attempt, 6)` giây (tối đa `60s`) nhân hệ số jitter ngẫu nhiên `[0.8, 1.2]` (±20%).

### 4.2 Wire Protocol Framing (`crates/shared/src/wire.rs`)
- **Định dạng khung:** `[u32 big-endian length N][N byte postcard payload]`. Kiểm tra `N <= giới hạn` **trước khi cấp phát buffer**.
- **Cờ năng lực (`Hello.capabilities`):**
  - `CAP_FOLDER_TRANSFER = 1 << 0`
  - `CAP_GROUP_CHAT = 1 << 1`
  - `CAP_MULTI_DEVICE_SYNC = 1 << 2`
  - `CAP_APP_E2EE = 1 << 3`
- **Mã đóng kết nối (`CloseCode`):** `Normal = 0`, `Duplicate = 1`, `UnknownPeer = 2`, `ProtocolViolation = 3`, `UnsupportedVersion = 4`.
- **Các bản tin điều khiển (`ControlMsg`):** `Hello`, `PairRequest`, `PairResponse`, `Chat`, `Ack` (`Delivered | Read`), `FileOffer`, `FolderOffer`, `BatchFileOffer`, `FileDecision` (`Accept { transfer_id, have_blocks } | Reject`), `FileCancel`, `Bye`, `DeviceCert`, `DeviceRevoke`, `E2ee`, `GroupInvite`, `GroupMsg`.
- **Cấu trúc luồng tệp (`StreamKind::File`):**
  1. `FileStreamHeader { transfer_id, start_block }` (tối đa `4 KiB`).
  2. Chuỗi `FileDataFrame::Block(BlockHeader { index, len, sha256 })` theo sau bởi đúng `len` byte dữ liệu thô, kết thúc bằng `FileDataFrame::EndMarker`.
  3. Phản hồi từ phía nhận: `FileResult { ok, reason: Option<FailReason> }`.

### 4.3 Đặc tả Mật mã học
| Cơ chế | Thuật toán & Tham số | Miền tách biệt (Domain / AAD) |
| :--- | :--- | :--- |
| **Safety Number** | Sắp xếp `(min(pk_a, pk_b), max(pk_a, pk_b))`; vòng 1: `SHA-256(domain \|\| first \|\| second)`; vòng 2..5200: `SHA-256(h)`; 6 chunk × 5 byte đầu → 40-bit BE `mod 100_000` (30 chữ số) | `b"rustp2p-safety-v1"` |
| **DeviceCertificate / Revocation** | Chữ ký Ed25519 bởi `AccountIdentity` | `b"rustp2p-device-cert-v1"` / `b"rustp2p-device-revoke-v1"` |
| **Double Ratchet** | X25519 DH + HKDF-SHA256 + HMAC-SHA256 (`0x01` msg key, `0x02` next chain) + XChaCha20-Poly1305 (nonce 24B); `init_pairwise` đối xứng theo `local_id < remote_id`; lưu tối đa `256` skipped keys | `b"rustp2p-dr-root-v1"` |
| **Sender Keys (Group E2EE)** | Symmetric Ratchet HMAC-SHA256 + XChaCha20-Poly1305 (nonce 24B) + Chữ ký Ed25519 của thiết bị gửi | `b"rustp2p-group-v1"` |
| **Short 6-Digit Invite** | Argon2id (`32 MiB`, `2` iterations, `1` lane, salt 16B) + XChaCha20-Poly1305 (nonce 24B) | `"rustp2p-short-invite-v1:<6digits>"` |
| **EncryptedFileSecretStore** | Argon2id (salt 16B) + XChaCha20-Poly1305 (nonce 24B) trên `postcard(BTreeMap)` | Header `b"RP2PK1"` |
| **Folder Manifest** | SHA-256 trên danh sách `(relative_path, size, sha256)` đã sắp xếp | `b"rustp2p-folder-manifest-v1"` |

### 4.4 Bảng Giới hạn Chống DoS & Hằng số Hệ thống (`crates/shared/src/limits.rs`)
| Hằng số | Giá trị | Mục đích |
| :--- | :--- | :--- |
| `MAX_CONTROL_FRAME` | `64 KiB` | Giới hạn khung điều khiển tối đa |
| `MAX_FILE_HEADER_FRAME` | `4 KiB` | Giới hạn header luồng tệp |
| `MAX_CHAT_BODY_BYTES` | `16 KiB` | Độ dài tối đa nội dung 1 tin nhắn |
| `MAX_DISPLAY_NAME_BYTES` / `MAX_GROUP_NAME_BYTES` | `64 B` | Giới hạn tên hiển thị / tên nhóm |
| `MAX_FILENAME_BYTES` / `MAX_RELATIVE_PATH_BYTES` | `255 B` / `1024 B` | Giới hạn tên tệp và đường dẫn tương đối |
| `MAX_FOLDER_DEPTH` / `MAX_FOLDER_FILES` | `32` / `10,000` | Chống bom thư mục lồng sâu / quá nhiều tệp |
| `MAX_GROUP_MEMBERS` | `128` | Số thành viên tối đa mỗi nhóm |
| `MAX_ENVELOPE_BYTES` / `MAX_SKIPPED_RATCHET_KEYS` | `48 KiB` / `256` | Giới hạn gói E2EE và bộ đệm khóa bỏ qua |
| `FILE_BLOCK_SIZE` / `FILE_WRITE_CHUNK` | `1 MiB` / `64 KiB` | Kích thước block xác thực và buffer I/O |
| `MAX_HLC_DRIFT_MS` | `300,000 ms` (5 phút) | Kẹp độ lệch đồng hồ tương lai |
| `MAX_HAVE_BLOCKS_RANGES` | `16,384` | Số khoảng block tối đa trong `FileDecision::Accept` |
| `DEFAULT_MAX_FILE_SIZE_BYTES` | `50 GiB` | Giới hạn kích thước tệp mặc định |
| `MAX_TICKET_BYTES` | `2,048 B` | Kích thước tối đa chuỗi ticket |

---

## 5. Đặc tả Dữ liệu & Lưu trữ

### 5.1 Cơ sở dữ liệu Client — SQLCipher (`rustp2p.db`)
- **Cấu hình vận hành:** Áp dụng `PRAGMA key = "x'<64-hex>'"` trước mọi truy vấn; bật `journal_mode = WAL`, `foreign_keys = ON`, `synchronous = NORMAL`; toàn bộ truy vấn chạy qua `tokio::task::spawn_blocking`.
- **Danh sách 13 bảng qua 3 bản Migration (`crates/p2p-core/src/store/migrations/`):**

| Migration | Bảng | Khóa chính / Ràng buộc & Chỉ mục | Vai trò |
| :--- | :--- | :--- | :--- |
| `0001_init.sql` | `settings` | `PK(key)` | Lưu cấu hình `Settings` dạng JSON (`app_settings`) |
| `0001_init.sql` | `contacts` | `PK(peer_id)` | Danh bạ, `trust` (0/1), `auto_accept_files`, `last_seen_ms` |
| `0001_init.sql` | `pairing_tickets` | `PK(ticket_id)` | Theo dõi hạn và cờ `used` của ticket dùng 1 lần |
| `0001_init.sql` | `messages` | `PK(id)`, `UNIQUE(peer_id, msg_id)`, `FK(peer_id) CASCADE`, `IDX(peer_id, hlc_wall_ms, hlc_counter)` | Tin nhắn 1-1, `seq`, HLC, `reply_to`, `status` (0..4) |
| `0001_init.sql` | `outbox` | `PK(msg_id)` | Hàng đợi gửi bền vững (`attempts`, `next_try_ms`) |
| `0001_init.sql` | `transfers` | `PK(transfer_id)`, `FK(peer_id) CASCADE` | Phiên truyền tệp (`outgoing`, `sha256`, `state`, `local_path`, `src_mtime`, `blocks_done`) |
| `0001_init.sql` | `transfer_blocks` | `PK(transfer_id, start_block)`, `FK(transfer_id) CASCADE` | Các khoảng block `[start_block, end_block)` đã xác thực |
| `0002_transfer_groups.sql` | `transfers` *(alter)* | Thêm `batch_id`, `relative_path`, `IDX(batch_id)` | Gom nhóm phiên truyền thư mục & đa người nhận |
| `0003_groups_and_devices.sql` | `devices` | `PK(device_id)`, `IDX(account_id)` | Thiết bị liên kết, `x25519_pub`, `cert_blob`, `revoked` |
| `0003_groups_and_devices.sql` | `groups` | `PK(group_id)` | Siêu dữ liệu nhóm chat E2EE |
| `0003_groups_and_devices.sql` | `group_members` | `PK(group_id, device_id)`, `FK(group_id) CASCADE` | Thành viên từng nhóm |
| `0003_groups_and_devices.sql` | `group_messages` | `PK(id)`, `UNIQUE(group_id, msg_id)`, `FK(group_id) CASCADE`, `IDX(group_id, hlc_wall_ms, hlc_counter)` | Lịch sử tin nhắn nhóm E2EE đã giải mã cục bộ |
| `0003_groups_and_devices.sql` | `crypto_sessions` | `PK(session_key)` | Trạng thái bền vững Double Ratchet (`dr:<hex>`) và Sender Keys (`sk:<group>:<sender>`) |
| `0003_groups_and_devices.sql` | `sync_events` | `PK(event_id)` | Nhật ký chống lặp đồng bộ đa thiết bị |

### 5.2 Cơ sở dữ liệu Mailbox Server — SQLite (`mailbox.db`)
Chạy chế độ `WAL` + `synchronous = NORMAL`, gồm 3 bảng:
1. **`envelopes`**: `PK(recipient_hex, envelope_hex)`, `payload BLOB`, `stored_at_ms`, `ttl_ms`, `IDX(recipient_hex, stored_at_ms ASC)`.
2. **`device_certs`**: `PK(device_hex)`, `cert_blob BLOB`, `updated_at_ms`.
3. **`short_invites`**: `PK(code)`, `salt BLOB`, `nonce BLOB`, `ciphertext BLOB`, `expires_at_ms`.

---

## 6. Đặc tả Giao diện Lập trình & Kết nối (API / IPC / UI)

### 6.1 Danh sách 41 Tauri IPC Commands (`src-tauri/src/commands.rs`)
Tất cả lệnh đều tách hàm `*_impl` pure async để kiểm thử tích hợp không cần GUI, validate chặt ID (hex 16B/32B), chặn symlink ở đường dẫn nguồn, và chỉ mở tệp/thư mục thông qua `transfer_id` tra cứu từ SQLCipher:

| Nhóm | Số lượng | Danh sách Commands |
| :--- | :---: | :--- |
| **Danh tính & Danh bạ** | 12 | `get_identity`, `set_display_name`, `create_ticket`, `create_short_invite`, `add_contact_from_ticket`, `add_contact_from_short_code`, `respond_pairing`, `list_contacts`, `remove_contact`, `get_safety_number`, `set_contact_trust`, `set_contact_auto_accept` |
| **Nhắn tin 1-1** | 4 | `send_message`, `list_messages`, `mark_read`, `retry_message` |
| **Truyền Tệp & Thư mục** | 9 | `offer_file`, `send_files_to_peers`, `offer_folder`, `offer_path`, `respond_offer`, `pause_transfer`, `resume_transfer`, `cancel_transfer`, `list_transfers` |
| **Cài đặt, OS & Log** | 5 | `get_settings`, `update_settings`, `open_transfer_folder`, `open_transfer_file`, `export_diagnostic_logs` |
| **Cập nhật tự động** | 2 | `check_update`, `install_update` |
| **Nhóm E2EE, Đa thiết bị & LAN** | 9 | `create_group`, `list_groups`, `send_group_message`, `list_group_messages`, `list_linked_devices`, `revoke_device`, `sync_from_mailbox`, `list_nearby_peers`, `pair_nearby_peer` |

### 6.2 12 Tauri Backend Events & `ProgressThrottler` (`src-tauri/src/events.rs`)
- **Danh sách sự kiện:** `peer_status_changed`, `pairing_request`, `message_received`, `message_status_changed`, `transfer_offer_received`, `transfer_progress`, `transfer_state_changed`, `group_message_received`, `group_updated`, `device_sync_applied`, `nearby_peers_changed`, `app_error`.
- **Cơ chế `ProgressThrottler`:**
  - Giới hạn tần suất phát `transfer_progress` tối đa **10 Hz** (`100 ms` / phiên truyền); cho phép phát ngay ở gói đầu tiên và khi đạt 100%.
  - Tính tốc độ trung bình hàm mũ (EMA) với cửa sổ `1 giây`, `alpha = 0.2`, và ước tính `eta_secs = ceil(remaining / ema_speed_bps)`.
  - Tự động giải phóng trạng thái khỏi bộ nhớ khi phiên truyền đạt trạng thái kết thúc (`Completed | Failed | Cancelled | Rejected`).

### 6.3 REST API của Untrusted HTTP Mailbox Server (`crates/mailbox-server`)
Giới hạn HTTP: Header tối đa `16 KiB` (`431`), Body tối đa `2 MiB` (`413`), `Connection: close`.

| Method & Path | Mô tả & Quy tắc xử lý | Mã phản hồi chính |
| :--- | :--- | :--- |
| `GET /health` | Kiểm tra trạng thái hoạt động (`{"status":"ok"}`) | `200` |
| `POST /v1/mailbox/deposit` | Lưu bản ghi `E2eeEnvelope` (idempotent `INSERT OR IGNORE`) | `200`, `400` |
| `GET /v1/mailbox/fetch/{recipient_hex}` | Dọn gói hết hạn TTL và trả danh sách gói theo `stored_at_ms ASC` | `200`, `400`, `500` |
| `DELETE /v1/mailbox/{recipient_hex}/{envelope_hex}` | Xóa gói sau khi client đã nhận và xử lý thành công | `200`, `400` |
| `POST /v1/certs` | Đăng tải / cập nhật (`UPSERT`) `DeviceCertificate` công khai | `200`, `400` |
| `GET /v1/certs/{device_hex}` | Tra cứu `DeviceCertificate` theo `DeviceId` (64 hex) | `200`, `404`, `400` |
| `POST /v1/invites` | Lưu bản mã của mã mời 6 số (TTL kẹp `[60, 600]s`, chặn ghi đè mã đang sống) | `201`, `409`, `400` |
| `GET /v1/invites/{code}` | **Burn-after-read** (xóa ngay khi lấy thành công); Rate limit **10 lần sai / 60s / IP** | `200`, `404`, `400`, `429` |

### 6.4 Kiến trúc Giao diện WebAssembly (`src-ui`)
- **Quản lý trạng thái (`state.rs`):** `AppUiState` cung cấp qua Leptos Context gồm 18 `RwSignal` đồng bộ thời gian thực với 12 backend events và 3 Tauri drag-drop events (`tauri://drag-enter`, `drag-leave`, `drag-drop`).
- **Các khu vực màn hình (`components/`):**
  - `Sidebar`: Thông tin định danh cục bộ, tìm nhanh (`Ctrl+K`), 4 nút hành động nhanh, danh sách Liên hệ (chấm trạng thái LAN/Direct/Relay/Offline + biểu tượng Verified + số tin chưa đọc), danh sách **Quanh đây (LAN)** và danh sách **Nhóm E2EE**.
  - `ChatPane` (3 chế độ): *Màn hình chào mừng / Tổng quan Node*, *Chat 1-1* (banner offline, tải tin cũ, reply trích dẫn, copy, retry, auto-scroll thông minh, bật/tắt tự nhận tệp), và *Chat nhóm E2EE* (hiển thị tên người gửi, phân tách ngày, kéo-thả & đính kèm tệp/thư mục).
  - `TransferTray`: Hiển thị tiến trình, `#batch_id`, tốc độ EMA, ETA, thanh tiến trình `scaleX` và các nút Tạm dừng / Tiếp tục / Hủy / Mở tệp / Mở thư mục.
  - **10 Modals:** `PairingRequestModal`, `IncomingOfferModal`, `AddContactModal`, `MyTicketModal`, `SafetyNumberModal`, `SettingsModal`, `MultiSendModal`, `CreateGroupModal`, `LinkedDevicesModal`, `QuickSearchModal`.
- **Zero-OOM UI:** Không sử dụng Browser File API (`<input type="file">`); mọi thao tác chọn tệp/thư mục đi qua `plugin:dialog|open` và chỉ truyền đường dẫn hệ thống tới backend Rust.

---

## 7. Đặc tả Yêu cầu Phi chức năng & Bảo mật

| Hạng mục | Yêu cầu / Cam kết kỹ thuật |
| :--- | :--- |
| **Bộ nhớ (Zero-OOM)** | Truyền tệp 100 MiB+ sử dụng bộ đệm đọc/ghi cố định `64 KiB`; không nạp nội dung tệp vào heap WASM hoặc Rust. |
| **Độ trễ tương tác** | Độ trễ tin nhắn 1-1 `p95 <= 200 ms` ngay cả khi đang truyền tệp 50 MiB song song (nhờ ưu tiên stream QUIC Control=100 > File=0). |
| **Độ chính xác giới hạn băng thông** | Tốc độ truyền thực tế bám sát mức cấu hình `upload_limit_kbps` / `download_limit_kbps` trong sai số ±15%. |
| **Bảo mật WebView (Tauri v2)** | CSP chặt: `default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ipc: http://ipc.localhost`. Capabilities tối thiểu (`core:default`, `dialog:allow-open`, `notification:default`, `updater:default`, `process:allow-restart`) — **không cấp quyền `fs:`**. |
| **Chất lượng mã nguồn** | Bật `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]` trên mã sản xuất; cấm nguồn git/registry lạ (`deny.toml`); 0 lỗ hổng `cargo audit`. |
| **Độ bền & Khôi phục** | Ghi nguyên tử `messages + outbox`; ghi tệp tạm `.part` + `rename` nguyên tử; tự động kết nối lại qua Pkarr/DNS/mDNS khi khởi động lại; tự nối lại phiên truyền tệp (`auto_resume_transfers`). |

---

## 8. Kiểm thử, CI/CD & Vận hành

### 8.1 Ma trận Kiểm thử Tự động
Ngoài unit tests và property tests (`proptest`) trong cả 5 crates, hệ thống có **7 bộ Integration / E2E Tests** (23 kịch bản tích hợp chính):
1. **`crates/p2p-core/tests/phase3_network.rs` (4 tests):** Kết nối QUIC, ticket dùng 1 lần, từ chối peer lạ, từ chối pairing, kết bạn 1 chạm LAN Nearby (tôn trọng công tắc bật/tắt).
2. **`crates/p2p-core/tests/phase4_chat.rs` (3 tests):** Outbox offline → online đúng thứ tự, chống trùng idempotent + Ack, kẹp drift HLC + Ack Read.
3. **`crates/p2p-core/tests/phase5_files.rs` (4 tests):** Truyền 50 MiB ngắt ở 50% và resume khớp SHA-256, phát hiện tệp nguồn bị sửa giữa chừng, truyền QUIC 50 MiB + đo p95 độ trễ chat ≤ 200 ms, kiểm chứng bộ đệm hằng 64 KiB cho tệp 100 MiB.
4. **`crates/p2p-core/tests/phase9_transfers.rs` (2 tests):** Kiểm chứng giới hạn băng thông, truyền đa người nhận và thư mục lồng nhau.
5. **`crates/p2p-core/tests/phase11_groups_sync.rs` (4 tests):** Đồng bộ 2 thiết bị idempotent, chat nhóm E2EE 3 thành viên offline-first qua Mailbox, bền vững khóa Account/X25519 qua restart, chat nhóm trực tiếp P2P hình sao không cần Mailbox.
6. **`crates/mailbox-server/tests/e2e_mailbox.rs` (3 tests):** 3 node offline trao đổi chứng chỉ và chat nhóm E2EE qua HTTP Mailbox; mã mời 6 số E2E + burn-after-read + kiểm chứng zero-plaintext trong `mailbox.db`; kiểm chứng rate-limit `429`.
7. **`src-tauri/tests/commands_integration.rs` (3 tests):** Kiểm thử end-to-end các lệnh IPC trên 2 `Node` thật và kiểm chứng chính sách CSP/Capabilities trong `tauri.conf.json`.

### 8.2 Quy trình CI/CD & Đóng gói
- **CI (`.github/workflows/ci.yml`):**
  - Chạy trên 3 hệ điều hành (`ubuntu-latest`, `windows-latest`, `macos-latest`): `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `cargo check` cho target `wasm32-unknown-unknown` (`shared`, `src-ui`).
  - Job bảo mật & WASM (`ubuntu-latest`): `cargo audit`, `cargo deny check`, và `trunk build`.
- **Phát hành (`.github/workflows/release.yml`):**
  - Kích hoạt khi đẩy tag `v*.*.*` hoặc `workflow_dispatch`; build `trunk build --release` và dùng `tauri-apps/tauri-action@v0` đóng gói đa nền tảng, ký Minisign (`TAURI_SIGNING_PRIVATE_KEY`) và sinh `latest.json`.
- **Lưu ý nền tảng MinGW Windows (`.cargo/config.toml`):** Sử dụng `link-arg=-Wl,--exclude-libs,ALL` cho target `x86_64-pc-windows-gnu` để tránh vượt giới hạn 65,535 export ordinals khi liên kết `iroh = 1.6.0`.

### 8.3 Biến Môi trường Vận hành & Checklist Phát hành
| Biến môi trường | Ứng dụng | Mô tả |
| :--- | :--- | :--- |
| `RUSTP2P_PROFILE` | `rustp2p-desktop` | Tách thư mục dữ liệu (`profiles/<name>`) và keyring service để chạy nhiều instance song song (tối đa 32 ký tự `[A-Za-z0-9_-]`) |
| `RUSTP2P_MAILBOX_URL` | `rustp2p-desktop` | Ghi đè địa chỉ Untrusted HTTP Mailbox Server khi khởi động |
| `MAILBOX_BIND` | `rustp2p-mailbox` | Địa chỉ lắng nghe HTTP (mặc định `127.0.0.1:8787`) |
| `MAILBOX_DB` | `rustp2p-mailbox` | Đường dẫn tệp SQLite (mặc định `mailbox.db`) |
| `RUST_LOG` | Cả hai | Bộ lọc mức độ log `tracing` (mặc định `info`) |

> **Checklist trước khi phát hành chính thức:** Sinh cặp khóa Minisign (`cargo tauri signer generate`), điền `plugins.updater.pubkey` vào `src-tauri/tauri.conf.json`, và cấu hình GitHub Secrets (`TAURI_SIGNING_PRIVATE_KEY`, `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`) cho workflow phát hành.
