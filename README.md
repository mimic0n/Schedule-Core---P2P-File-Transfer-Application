# RustP2P v2 — Ứng dụng Desktop P2P Nhắn tin & Truyền tệp lớn (WIP)

> **Tài liệu tạm theo dõi tiến độ xây dựng hệ thống.**  
> Nguồn đặc tả kỹ thuật: [Spec.md](Spec.md) · Nhật ký quyết định & phiên bản ghim: [DECISIONS.md](DECISIONS.md)

---

## 1. Tổng quan
**RustP2P** là ứng dụng desktop ngang hàng (P2P) viết bằng **Rust** (không viết JavaScript/TypeScript thủ công) hỗ trợ:
- Nhắn tin 1-1 offline-first (outbox bền vững, HLC có kẹp độ lệch, `Delivered`/`Read` Ack, chống trùng).
- Truyền tệp dung lượng lớn **Zero-OOM** (băm luồng 64 KiB, xác minh theo block 1 MiB, tạm dừng/tiếp tục resume, `.part` + đổi tên nguyên tử, làm sạch tên tệp).
- Kết nối trực tiếp qua LAN (mDNS) và Internet (QUIC + hole punching + relay dự phòng bằng `iroh = 1.6.0`), xác thực bằng khóa Ed25519 + Safety Number.

---

## 2. Tiến độ theo giai đoạn (Mục 15 `Spec.md`)

| GĐ | Nội dung | Trạng thái | Kiểm chứng |
| :-- | :--- | :--- | :--- |
| **0** | Khung Cargo workspace, `rust-toolchain.toml`, CI, `deny.toml`, ghim version | ✅ Hoàn thành | `cargo check --workspace` xanh |
| **1** | `crates/shared`: kiểu wire, giới hạn (`limits.rs`), HLC, ID (UUIDv7), Safety Number | ✅ Hoàn thành | 21 unit/property test xanh; build `wasm32` sạch |
| **2** | `p2p-core` lõi: `Store` (SQLCipher + migration), `identity` (keyring + fallback mã hóa), `error` | ✅ Hoàn thành | Test migration, khóa SQLCipher, mock keyring & fallback file |
| **3** | Mạng: endpoint `iroh 1.6.0`, mDNS, `SessionManager`, handshake, Control stream, pairing 1 lần, ưu tiên stream | ✅ Hoàn thành | 3 integration test 2-node (pairing + chat, chặn peer lạ, từ chối pairing) |
| **4** | Chat đầy đủ: outbox nguyên tử, backoff/retry, `Delivered`/`Read` Ack, chống trùng, HLC drift clamping | ✅ Hoàn thành | 3 integration test 2-node (5 tin offline→online, trùng lặp, HLC + `Read`) |
| **5** | Engine tệp: sender/receiver luồng 64 KiB, block 1 MiB, resume, `.part` + rename nguyên tử, `sanitize`, `FaultyStream` | ✅ Hoàn thành | 4 integration test (50 MiB ngắt/resume khớp SHA-256, sửa tệp nguồn, 100 MiB streaming, chat p95 ≤ 200 ms khi gửi 50 MiB) |
| **6** | `src-tauri`: state, lệnh IPC, sự kiện, throttle tiến trình 10 Hz + EMA, capabilities/CSP | ⏳ Chưa làm | — |
| **7** | `src-ui` (Leptos CSR → WASM): toàn bộ màn hình, trạng thái lỗi/offline, i18n `vi`/`en` | ⏳ Chưa làm | — |
| **8** | Hoàn thiện: xoay vòng log, cài đặt, System Tray, đóng gói, tài liệu người dùng | ⏳ Chưa làm | — |

**Tổng hiện tại:** **59/59 test xanh** (`shared`: 21, `p2p-core` unit: 28, integration 2-node: 10); `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings` và `cargo check -p shared --target wasm32-unknown-unknown` đều sạch.

---

## 3. Cấu trúc Workspace hiện tại

```text
├── Cargo.toml                  # Workspace & ghim cứng phiên bản (=x.y.z)
├── .cargo/config.toml          # Cờ linker MinGW cho iroh 1.6.0 trên Windows GNU
├── .gitignore
├── Spec.md                     # Đặc tả kỹ thuật (nguồn sự thật duy nhất)
├── DECISIONS.md                # Phiên bản đã ghim & quyết định kiến trúc
├── crates/
│   ├── shared/                 # Kiểu dùng chung native + WASM (wire, hlc, ids, limits, safety, ui_types)
│   └── p2p-core/               # Lõi P2P độc lập UI
│       ├── src/error.rs
│       ├── src/identity.rs
│       ├── src/store/          # SQLCipher + migrations/0001_init.sql
│       ├── src/net/            # endpoint, codec, priority, session
│       ├── src/trust.rs        # PairingTicket, QR SVG, Safety Number
│       ├── src/chat/           # service, outbox
│       ├── src/files/          # state, sanitize, hashing, sender, receiver
│       ├── src/testing/        # TestNode, FaultyStream
│       └── tests/              # phase3_network.rs, phase4_chat.rs, phase5_files.rs
├── src-tauri/                  # Khung desktop shell (triển khai ở GĐ 6)
└── src-ui/                     # Khung giao diện Leptos WASM (triển khai ở GĐ 7)
```

---

## 4. Lệnh kiểm tra nhanh

### Linux / macOS / Windows MSVC
```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo check -p shared --target wasm32-unknown-unknown
```

### Windows MinGW (`x86_64-pc-windows-gnu` với Strawberry OpenSSL cục bộ)
```powershell
$env:OPENSSL_NO_VENDOR='1'
$env:OPENSSL_DIR='C:\Strawberry\c'
$env:OPENSSL_STATIC='1'
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo check -p shared --target wasm32-unknown-unknown
```
