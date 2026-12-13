# PHÂN TÍCH CẤU TRÚC THƯ MỤC & CHỨC NĂNG — RustP2P v2 (`Schedule_Core`)

> Tài liệu phân tích chi tiết vai trò, chức năng và thành phần bên trong **từng thư mục và thư mục con** trong toàn bộ cây mã nguồn **RustP2P v2** (`C:\Users\Grey\Downloads\Schedule_Core`).
>
> **Ngày lập:** `2026-12-13`

---

## 1. Cây Thư mục Tổng thể

```text
Schedule_Core/
├── .cargo/                             # Cấu hình biên dịch Cargo theo nền tảng (MinGW Windows)
├── .git/                               # Kho lưu trữ lịch sử Git (tự sinh)
├── .github/
│   └── workflows/                      # Pipeline CI/CD & phát hành đa nền tảng (GitHub Actions)
├── crates/                             # Các thư viện lõi và dịch vụ độc lập (headless)
│   ├── shared/
│   │   └── src/                        # Kiểu dữ liệu, wire protocol & hằng số dùng chung (Native + WASM)
│   ├── p2p-core/
│   │   ├── src/
│   │   │   ├── chat/                   # Dịch vụ nhắn tin 1-1 & hàng đợi gửi (Outbox)
│   │   │   ├── crypto/                 # E2EE (Double Ratchet, Sender Keys, chứng chỉ thiết bị)
│   │   │   ├── files/                  # Động cơ truyền tệp Zero-OOM, thư mục, giới hạn băng thông
│   │   │   ├── net/                    # Vận chuyển QUIC (iroh), ưu tiên stream, phiên kết nối
│   │   │   ├── store/
│   │   │   │   └── migrations/         # Các bản nâng cấp lược đồ CSDL SQLCipher (0001..0003)
│   │   │   └── testing/                # Công cụ giả lập lỗi mạng cho kiểm thử truyền tệp
│   │   └── tests/                      # Bộ kiểm thử tích hợp theo giai đoạn (Phase 3, 4, 5, 9, 11)
│   └── mailbox-server/
│       ├── src/                        # Máy chủ Untrusted HTTP Mailbox (SQLite WAL)
│       └── tests/                      # Kiểm thử E2E Mailbox & mã mời ngắn 6 số
├── Plan/                               # Tài liệu thiết kế và quyết định kiến trúc ban đầu
├── report/                             # Thư mục lưu báo cáo & tài liệu đặc tả hệ thống
├── src-tauri/                          # Lớp ứng dụng Desktop (Tauri v2 Backend Shell)
│   ├── capabilities/                   # Khai báo quyền tối thiểu (ACL) cho WebView
│   ├── gen/
│   │   └── schemas/                    # JSON schemas quyền Tauri v2 tự sinh lúc build
│   ├── icons/                          # Biểu tượng ứng dụng đa kích thước (PNG, ICO)
│   ├── src/                            # IPC commands, event bridge, tray, logging, auto-updater
│   └── tests/                          # Kiểm thử tích hợp lớp lệnh Tauri IPC
├── src-ui/                             # Giao diện người dùng (Leptos 0.8 CSR → WebAssembly)
│   ├── dist/                           # Sản phẩm build WASM/CSS/HTML do Trunk sinh ra
│   ├── fonts/                          # Bộ phông chữ cục bộ (IBM Plex Sans & Mono, hỗ trợ Tiếng Việt)
│   └── src/
│       ├── components/                 # Các thành phần giao diện Reactive (App, Sidebar, Chat, Modals...)
│       └── i18n/                       # Bản địa hóa đa ngôn ngữ (Tiếng Việt / English)
├── target/                             # Thư mục hiện vật biên dịch Rust (tự sinh)
├── Cargo.toml                          # Cấu hình Cargo Workspace & ghim phiên bản phụ thuộc toàn cục
├── Cargo.lock                          # Khóa phiên bản cây phụ thuộc chính xác
├── deny.toml                           # Chính sách kiểm duyệt license, bảo mật & nguồn crate (cargo-deny)
├── rust-toolchain.toml                 # Khai báo toolchain Rust chuẩn (stable, rustfmt, clippy, wasm32)
├── README.md                           # Tài liệu giới thiệu, hướng dẫn build & sử dụng nhanh
├── UPDATED.md                          # Nhật ký cập nhật mã nguồn theo từng đợt phát triển
├── .gitignore                          # Quy tắc loại trừ tệp tạm khỏi Git
└── mailbox.db / -shm / -wal            # Tệp CSDL SQLite cục bộ khi chạy thử mailbox-server
```

---

## 2. Sơ đồ Quan hệ Phụ thuộc giữa các Thư mục

```mermaid
flowchart LR
    UI["src-ui/\n(Leptos WASM)"] <-->|"IPC & Events"| TAURI["src-tauri/\n(Tauri v2 Shell)"]
    TAURI --> CORE["crates/p2p-core/\n(Headless P2P Engine)"]
    CORE <-->|"HTTP/1.1 E2EE"| MB["crates/mailbox-server/\n(Untrusted Mailbox)"]
    UI -.-> SHARED["crates/shared/\n(Wire, HLC, DTOs)"]
    TAURI -.-> SHARED
    CORE -.-> SHARED
    CI[".github/workflows/\n(CI & Release)"] -.->|"kiểm tra & đóng gói"| TAURI
    CI -.->|"kiểm tra & build WASM"| UI
    CI -.->|"kiểm thử"| CORE
    CI -.->|"kiểm thử"| MB
```

---

## 3. Phân tích Chi tiết Từng Thư mục & Chức năng

### 3.1 Thư mục gốc (`/`)
Chứa các tệp điều phối toàn bộ Workspace Rust và tài liệu tổng quan dự án:
- **`Cargo.toml`**: Định nghĩa Workspace gồm 5 thành viên (`crates/shared`, `crates/p2p-core`, `crates/mailbox-server`, `src-tauri`, `src-ui`), edition `2024`, MSRV `1.85` và ghim cứng phiên bản toàn bộ thư viện phụ thuộc.
- **`Cargo.lock`**: Khóa phiên bản tất cả crate (đảm bảo build tái lập 100% và vượt qua `cargo audit`).
- **`deny.toml`**: Cấu hình `cargo-deny` kiểm duyệt 13 giấy phép mã nguồn mở hợp lệ, cấm registry/git lạ ngoài `crates.io-index`.
- **`rust-toolchain.toml`**: Tự động yêu cầu `stable`, `rustfmt`, `clippy` và target `wasm32-unknown-unknown`.
- **`README.md` / `UPDATED.md`**: Hướng dẫn sử dụng, build/test và nhật ký tiến hóa mã nguồn theo từng đợt.
- **`mailbox.db` (`-wal`, `-shm`)**: Tệp cơ sở dữ liệu SQLite phát sinh tại chỗ khi chạy `rustp2p-mailbox` cục bộ trong quá trình kiểm thử.

---

### 3.2 `.cargo/`
- **Chức năng:** Cấu hình trình biên dịch và trình liên kết (linker) đặc thù cho nền tảng.
- **Thành phần:**
  - `config.toml`: Đặt `rustflags = ["-C", "link-arg=-Wl,--exclude-libs,ALL"]` cho target `x86_64-pc-windows-gnu` (MinGW) nhằm ngăn lỗi tràn giới hạn 65,535 export ordinals của định dạng PE/COFF khi liên kết `iroh = 1.6.0`.

---

### 3.3 `.github/` và `.github/workflows/`
- **Chức năng:** Tự động hóa kiểm tra chất lượng (CI), kiểm toán bảo mật và đóng gói phát hành đa nền tảng (CD).
- **Thành phần:**
  - `ci.yml`: Chạy trên Ubuntu, Windows, macOS (`cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test --workspace`, kiểm tra target `wasm32-unknown-unknown`), đồng thời chạy `cargo audit`, `cargo deny check` và `trunk build`.
  - `release.yml`: Kích hoạt khi đẩy tag `v*.*.*`; build `src-ui` chế độ release, đóng gói bộ cài Windows/macOS/Linux bằng `tauri-action`, ký Minisign và tạo tệp `latest.json` cho Auto-Updater.

---

### 3.4 `crates/` — Các thư viện lõi và dịch vụ độc lập

#### 3.4.1 `crates/shared/` và `crates/shared/src/`
- **Chức năng:** Lớp hợp đồng dữ liệu dùng chung cho cả **Native** (`p2p-core`, `src-tauri`) và **WebAssembly** (`src-ui`). Tuyệt đối không chứa phụ thuộc runtime (`tokio`, `iroh`, `rusqlite`) hay API hệ điều hành.
- **Thành phần (`src/`):**
  - `ids.rs`: Định nghĩa `PeerId`, `AccountId`, `DeviceId` (32 byte), `MsgId`, `TransferId`, `BatchId`, `GroupId`, `EventId`, `EnvelopeId`, `TicketId` (16 byte, UUIDv7) cùng tiện ích mã hóa/giải mã hex.
  - `hlc.rs`: Đồng hồ logic lai (`Hlc`, `HlcClock`) đảm bảo thứ tự tin nhắn đơn điệu và kẹp độ lệch tương lai tối đa 5 phút.
  - `limits.rs`: Tập trung toàn bộ hằng số giao thức (`ALPN = /rustp2p/1`, cờ năng lực `CAP_*`, `LAN_NEARBY_TICKET_ID`) và ngưỡng chống DoS (`MAX_CONTROL_FRAME = 64 KiB`, `FILE_BLOCK_SIZE = 1 MiB`, `FILE_WRITE_CHUNK = 64 KiB`...).
  - `safety.rs`: Công thức tính **Safety Number** 30 chữ số (SHA-256 lặp 5,200 vòng) và tạo/xác minh chuỗi QR.
  - `wire.rs`: Định nghĩa giao thức dây nhị phân (`postcard`), khung đóng gói độ dài 4-byte, `ControlMsg`, `FileStreamHeader`, `FileDataFrame`, `FileResult`, `E2eeEnvelope`, `GroupEnvelope`, `SyncEvent`, `CloseCode` và đại số khoảng block.
  - `ui_types.rs`: Toàn bộ kiểu dữ liệu DTO trao đổi qua Tauri IPC (`ContactInfo`, `MessageInfo`, `TransferInfo`, `GroupInfo`, `Settings`, `UiError`, `ErrorCode`, hằng số `event_names`).
  - `lib.rs`: Điểm xuất (re-export) các module con của crate `shared`.

#### 3.4.2 `crates/p2p-core/` — Động cơ P2P Headless
- **Chức năng:** Thực thi toàn bộ nghiệp vụ mạng ngang hàng, bảo mật, lưu trữ mã hóa, chat 1-1, truyền tệp lớn, chat nhóm E2EE và đồng bộ đa thiết bị — hoàn toàn tách biệt khỏi giao diện đồ họa.
- **Các tệp gốc trong `crates/p2p-core/src/`:**
  - `lib.rs`: Định nghĩa thực thể trung tâm `Node` / `NodeInner`, khởi tạo và điều phối 6 vòng lặp nền (session, accept, event loop, outbox retry, mailbox sync, mDNS nearby), API cấp cao và `NodeEvent`.
  - `error.rs`: Phân cấp lỗi `CoreError` và ánh xạ chuẩn hóa sang `UiError` / `ErrorCode`.
  - `identity.rs`: Danh tính cục bộ `LocalIdentity` (Ed25519) và trait `SecretStore` với 3 cài đặt (`OsKeyringStore`, `EncryptedFileSecretStore` Argon2id + XChaCha20-Poly1305, `InMemorySecretStore`).
  - `trust.rs`: Tạo/giải mã `PairingTicket` (`rp2p1...`), lọc địa chỉ IP mặc định, dựng mã QR SVG và `SafetyNumberInfo`.
  - `group_sync.rs`: Nghiệp vụ chat nhóm E2EE, tạo/liên kết/thu hồi thiết bị (`DeviceLinkBundle`, `DeviceRevocation`), chuyển tiếp gói tin nhóm hình sao (star-topology relay) và đồng bộ đa thiết bị (`SyncEvent`).
  - `mailbox.rs`: Trait `UntrustedMailbox`, cài đặt `InMemoryMailbox` (test) và `HttpMailbox` (HTTP/1.1 client), cùng cơ chế mã hóa/giải mã mã mời ngắn 6 chữ số (Argon2id + XChaCha20-Poly1305).
- **Các thư mục con trong `crates/p2p-core/src/`:**
  - **`chat/`**:
    - `service.rs`: Xử lý gửi/nhận tin nhắn 1-1, chống trùng idempotent, cập nhật `Ack` đơn điệu (`Pending → Sent → Delivered → Read`), trả lời trích dẫn (`reply_to`), đánh dấu đã đọc và phân trang.
    - `outbox.rs`: Hàng đợi gửi bền vững xả theo `seq ASC`, giới hạn `8` tin in-flight/peer, backoff `1s..60s`, tối đa `20` lần thử.
    - `mod.rs`: Khai báo module `chat`.
  - **`crypto/`**:
    - `mod.rs`: Cài đặt `AccountIdentity`, `DeviceX25519Key`, **Double Ratchet** (X25519 + HKDF-SHA256 + HMAC-SHA256 + XChaCha20-Poly1305, hỗ trợ `init_pairwise` đối xứng) và **Sender Keys** (HMAC-SHA256 + XChaCha20-Poly1305 + Ed25519).
  - **`files/`**:
    - `state.rs`: Máy trạng thái phiên truyền tệp (`Preparing` → `Completed`/`Failed`/`Cancelled`) và tính hình học block.
    - `hashing.rs`: Băm SHA-256 luồng hằng số 64 KiB và bộ đệm `FileHashCache` (băm 1 lần khi gửi nhiều người).
    - `sanitize.rs`: Làm sạch tên tệp & đường dẫn tương đối chống Path Traversal, chặn tên thiết bị Windows, đặt tên `.rustp2p-<id>.part` và dọn tệp `.part` mồ côi.
    - `folder.rs`: Quét thư mục không đệ quy bằng stack, bỏ qua symlink, ép giới hạn độ sâu/số tệp và tính `manifest_sha256`.
    - `bandwidth.rs`: `BandwidthLimiter` (Token Bucket với `AtomicU64`, lock-free khi không giới hạn, hot-reload).
    - `sender.rs`: Luồng gửi tệp theo block 1 MiB / chunk 64 KiB, kiểm tra tệp nguồn không bị sửa giữa chừng, chỉ gửi các block còn thiếu.
    - `receiver.rs`: Luồng nhận tệp ghi vào `.part`, xác thực SHA-256 từng block, lưu tiến trình vào SQLite theo lô, kiểm tra SHA-256 tổng và `rename` nguyên tử.
    - `mod.rs`: Khai báo module `files`.
  - **`net/`**:
    - `endpoint.rs`: Bọc `iroh::Endpoint` + `MdnsAddressLookup`, cấu hình ALPN `/rustp2p/1`, tham số QUIC và phân loại kết nối (`Lan` / `Direct` / `Relay`).
    - `session.rs`: Quản lý vòng đời kết nối từng peer, handshake, pairing, backoff có jitter (±20%) và phân xử kết nối trùng (`local_id < remote_id`).
    - `codec.rs`: Đọc/ghi khung dữ liệu trên QUIC stream kèm kiểm tra độ dài tối đa trước khi cấp phát bộ nhớ.
    - `priority.rs`: Thiết lập ưu tiên stream QUIC (`Control = 100`, `File = 0`).
    - `mod.rs`: Khai báo module `net`.
  - **`store/`** và **`store/migrations/`**:
    - `store/mod.rs`: Lớp truy cập cơ sở dữ liệu **SQLCipher** (WAL, `foreign_keys = ON`, chạy qua `tokio::task::spawn_blocking`) và toàn bộ truy vấn CRUD.
    - `store/migrations/0001_init.sql`: Khởi tạo 7 bảng cốt lõi (`settings`, `contacts`, `pairing_tickets`, `messages`, `outbox`, `transfers`, `transfer_blocks`).
    - `store/migrations/0002_transfer_groups.sql`: Thêm cột `batch_id`, `relative_path` và chỉ mục phục vụ truyền thư mục & đa người nhận.
    - `store/migrations/0003_groups_and_devices.sql`: Thêm 6 bảng cho nhóm E2EE & đa thiết bị (`devices`, `groups`, `group_members`, `group_messages`, `crypto_sessions`, `sync_events`).
  - **`testing/`**:
    - `faulty_stream.rs`: Bộ bọc stream giả lập ngắt kết nối tại ngưỡng byte chỉ định để kiểm thử resume tệp 50 MiB.
    - `mod.rs`: Khai báo module `testing`.
- **`crates/p2p-core/tests/`**:
  - Chứa 5 bộ kiểm thử tích hợp thực chiến: `phase3_network.rs` (mạng QUIC, pairing, LAN Nearby), `phase4_chat.rs` (chat offline-first, HLC), `phase5_files.rs` (truyền 50–100 MiB Zero-OOM, resume, độ trễ chat p95 ≤ 200 ms), `phase9_transfers.rs` (băng thông, thư mục, đa người nhận), `phase11_groups_sync.rs` (chat nhóm E2EE, đa thiết bị, bền vững khóa).

#### 3.4.3 `crates/mailbox-server/`
- **Chức năng:** Máy chủ hộp thư trung gian mù độc lập (`rustp2p-mailbox`) phục vụ chat nhóm E2EE offline-first, phân phát chứng chỉ công khai và trao đổi mã mời ngắn 6 số.
- **Thành phần:**
  - `src/lib.rs`: Cài đặt HTTP/1.1 server nhẹ trực tiếp trên `tokio::net::TcpListener`, lưu trữ SQLite WAL (`envelopes`, `device_certs`, `short_invites`), 8 REST endpoints, dọn TTL tự động, burn-after-read và rate-limit 10 lần sai/60s theo IP.
  - `src/main.rs`: Điểm vào binary, đọc biến môi trường `MAILBOX_BIND`, `MAILBOX_DB`, `RUST_LOG` và lắng nghe `Ctrl+C` để tắt an toàn.
  - `tests/e2e_mailbox.rs`: Kiểm thử E2E 3 node offline chat nhóm qua HTTP Mailbox, kiểm thử mã mời 6 số (zero-plaintext, burn-after-read, chống brute-force `429`).

---

### 3.5 `src-tauri/` — Vỏ Ứng dụng Desktop (Tauri v2)
- **Chức năng:** Đóng gói lõi `p2p-core` thành ứng dụng desktop gốc Windows/macOS/Linux, cung cấp cầu nối IPC an toàn cho WebView, quản lý vòng đời cửa sổ, khay hệ thống, nhật ký và cập nhật tự động.
- **Các thư mục con & tệp:**
  - **`src/`**:
    - `main.rs`: Điểm vào tiến trình desktop (ẩn cửa sổ console trên Windows release).
    - `lib.rs`: Cấu hình `tauri::Builder`, nạp 4 plugins (`dialog`, `notification`, `process`, `updater`), đăng ký 41 IPC commands, xử lý `RUSTP2P_PROFILE`, ẩn cửa sổ xuống tray khi đóng và tắt `Node` an toàn khi thoát.
    - `state.rs`: Định nghĩa `AppState`, khởi tạo `Node` cùng keyring/SQLCipher/Mailbox URL, dọn `.part` mồ côi khi khởi động.
    - `commands.rs`: Cài đặt toàn bộ 41 Tauri IPC commands (tách hàm `*_impl` pure async), validate ID/settings, chặn symlink và chỉ cho phép mở tệp qua `transfer_id`.
    - `events.rs`: Cầu nối chuyển `NodeEvent` thành 12 Tauri Events, cài đặt `ProgressThrottler` (10 Hz, tốc độ EMA `alpha = 0.2`, ETA) và thông báo hệ thống khi ứng dụng ở nền.
    - `tray.rs`: Khởi tạo biểu tượng và menu chuột phải System Tray (`Open RustP2P` / `Quit`).
    - `logging.rs`: Ghi log xoay vòng hằng ngày (`tracing-appender`), bộ lọc che dữ liệu nhạy cảm (`sanitize_log_line`), xuất tệp chẩn đoán tối đa 2 MiB và dọn `.part` mồ côi.
    - `updater.rs`: Kiểm tra và cài đặt bản cập nhật có xác minh chữ ký Minisign, tự động chặn khởi động lại khi đang có phiên truyền tệp hoạt động.
  - **`capabilities/`**:
    - `default.json`: Chính sách quyền tối thiểu cho cửa sổ `main` (`core:default`, `dialog:allow-open`, `notification:default`, `updater:default`, `process:allow-restart` — không cấp quyền đọc/ghi filesystem cho WebView).
  - **`gen/schemas/`**:
    - Các tệp JSON schema (`acl-manifests.json`, `capabilities.json`, `desktop-schema.json`, `windows-schema.json`) do Tauri v2 tự sinh trong quá trình biên dịch để kiểm tra hợp lệ quyền ACL.
  - **`icons/`**:
    - Bộ biểu tượng ứng dụng (`32x32.png`, `128x128.png`, `icon.ico`) dùng cho cửa sổ, System Tray và bộ cài đặt.
  - **`tests/`**:
    - `commands_integration.rs`: Kiểm thử tích hợp các lệnh IPC trực tiếp trên 2 `Node` thật và kiểm chứng tự động CSP/Capabilities trong `tauri.conf.json`.
  - **Tệp cấu hình gốc (`src-tauri/`):** `Cargo.toml` (bật sẵn `default = ["custom-protocol"]`), `build.rs` (gọi `tauri_build::build()`), `tauri.conf.json` (khai báo CSP chặt, kích thước cửa sổ, đường dẫn `../src-ui/dist`, cấu hình bundle & updater).

---

### 3.6 `src-ui/` — Giao diện Người dùng (Leptos 0.8 WASM)
- **Chức năng:** Giao diện người dùng phản ứng (Reactive UI) viết 100% bằng Rust, biên dịch thành WebAssembly chạy bên trong Tauri WebView.
- **Các tệp gốc (`src-ui/`):**
  - `Cargo.toml`, `Trunk.toml`: Cấu hình biên dịch WASM bằng Trunk.
  - `index.html`: Khung HTML nạp phông chữ cục bộ, `styles.css` và mô-đun WASM.
  - `styles.css`: Hệ thống thiết kế CSS dùng biến màu hỗ trợ chủ đề Tối (`dark`) và Sáng (`[data-theme="light"]`).
- **Các thư mục con:**
  - **`src/`**:
    - `main.rs` / `lib.rs`: Điểm vào gắn ứng dụng Leptos lên DOM (chỉ trên `wasm32`, có stub trên native để chạy `cargo test`).
    - `ipc.rs`: Cầu nối `wasm-bindgen` gọi thẳng `window.__TAURI__.core.invoke` / `event.listen` cho 41 lệnh IPC và hộp thoại chọn tệp `plugin:dialog|open` (Zero-OOM).
    - `state.rs`: `AppUiState` quản lý 18 `RwSignal`, khởi tải dữ liệu ban đầu, đăng ký 12 backend events + 3 sự kiện kéo-thả Tauri và phân trang tin nhắn.
    - `format.rs`: Định dạng dung lượng, tốc độ, ETA, phần trăm tiến trình, chữ viết tắt avatar, giờ `HH:MM` và nhãn ngày `YYYY-MM-DD`.
  - **`src/components/`**:
    - `app.rs`: Khung ứng dụng chính, xử lý đổi Theme (`Dark`/`Light`/`System`), phím tắt toàn cục (`Ctrl+K`, `Ctrl+,`, `Esc`), lớp phủ kéo-thả và Toast lỗi.
    - `sidebar.rs`: Thanh bên trái hiển thị định danh, tìm nhanh, 4 nút thao tác, danh sách liên hệ, mục **Quanh đây (LAN)** và danh sách **Nhóm E2EE**.
    - `chat.rs`: Khu vực hội thoại với 3 chế độ (Màn hình chào mừng, Chat 1-1, Chat nhóm E2EE), tự cuộn thông minh, menu Reply/Copy và thanh soạn thảo đính kèm tệp/thư mục.
    - `transfer_tray.rs`: Khay theo dõi tiến trình truyền tệp, tốc độ EMA, ETA và điều khiển Pause/Resume/Cancel/Mở tệp/Mở thư mục.
    - `modals.rs`: Toàn bộ 10 hộp thoại tương tác (Pairing, Nhận tệp, Thêm bạn/Mã 6 số, Ticket/QR, Safety Number, Cài đặt, Gửi nhiều người, Tạo nhóm, Thiết bị liên kết, Tìm nhanh).
    - `icons.rs`: 15 biểu tượng SVG nội tuyến sắc nét.
    - `mod.rs`: Khai báo các component.
  - **`src/i18n/`**:
    - `mod.rs`, `vi.rs`, `en.rs`: Từ điển giao diện tĩnh hoàn chỉnh cho Tiếng Việt và Tiếng Anh, tự nhận diện ngôn ngữ hệ điều hành qua `navigator.language`.
  - **`fonts/`**:
    - 15 tệp phông chữ `.woff2` cục bộ (`IBM Plex Sans` và `IBM Plex Mono` gồm đầy đủ bộ ký tự `latin`, `latin-ext`, `vietnamese`) giúp ứng dụng hoạt động 100% offline không phụ thuộc CDN ngoài.
  - **`dist/`**:
    - Thư mục đầu ra do `trunk build` sinh ra (chứa `index.html`, tệp `.wasm`, glue `.js`, `.css` và `fonts/`), được `src-tauri` nhúng trực tiếp vào tệp thực thi `.exe`/app bundle.

---

### 3.7 `Plan/` và `report/`
- **`Plan/`**: Chứa tài liệu lập kế hoạch kiến trúc ban đầu của dự án:
  - `Spec.md`: Bản đặc tả thiết kế khởi điểm trước khi triển khai các giai đoạn.
  - `DECISIONS.md`: Nhật ký các quyết định kỹ thuật (ADR) lý giải lựa chọn công nghệ (`iroh`, SQLCipher, Leptos CSR, Double Ratchet...).
- **`report/`**: Thư mục lưu trữ các báo cáo phân tích và tài liệu đặc tả phản ánh mã nguồn thực tế hiện tại:
  - `SYSTEM_SPECIFICATION.md`: Tài liệu đặc tả hệ thống đầy đủ của RustP2P v2.
  - `DIRECTORY_ANALYSIS.md`: Tài liệu phân tích cây thư mục và chức năng từng folder (tài liệu này).

---

### 3.8 Thư mục Hệ thống & Sinh tự động (`.git/`, `target/`)
- **`.git/`**: Lưu trữ đối tượng, nhánh và lịch sử commit của Git (không chỉnh sửa thủ công).
- **`target/`**: Chứa hiện vật biên dịch trung gian và tệp thực thi đầu ra (`target/debug/rustp2p-desktop.exe`, `target/debug/rustp2p-mailbox.exe`, bản release...) do Cargo quản lý và bị loại trừ trong `.gitignore`.

---

## 4. Bảng Tóm tắt Nhanh (Quick Reference)

| Thư mục | Vai trò chính | Mục tiêu biên dịch |
| :--- | :--- | :--- |
| `.cargo/` | Cấu hình linker MinGW Windows | Build config |
| `.github/workflows/` | Kiểm thử tự động (CI), bảo mật và phát hành đa nền tảng (CD) | GitHub Actions |
| `crates/shared/` | Kiểu định danh, HLC, Wire Protocol, Safety Number, DTOs | Native + `wasm32` |
| `crates/p2p-core/` | Nhân P2P: QUIC, mDNS, Chat, File Zero-OOM, E2EE, SQLCipher | Native |
| `crates/mailbox-server/` | Máy chủ Untrusted HTTP Mailbox + SQLite (E2EE, Certs, Mã 6 số) | Native (`rustp2p-mailbox`) |
| `src-tauri/` | Desktop Shell: 41 IPC, 12 Events, Tray, Log, Auto-Updater, ACL | Native (`rustp2p-desktop`) |
| `src-ui/` | Giao diện Leptos 0.8 CSR, i18n `vi`/`en`, Theme, Fonts cục bộ | `wasm32` → `src-ui/dist/` |
| `Plan/` | Tài liệu thiết kế và quyết định kiến trúc ban đầu | Tài liệu |
| `report/` | Báo cáo đặc tả hệ thống và phân tích cấu trúc mã nguồn thực tế | Tài liệu |
| `target/`, `.git/` | Hiện vật biên dịch Cargo và kho lịch sử Git | Tự sinh |
