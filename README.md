# RustP2P v2 — Ứng dụng Desktop P2P Nhắn tin & Truyền tệp lớn

> Ứng dụng desktop ngang hàng (P2P) xây dựng 100% bằng **Rust** (không viết JavaScript/TypeScript thủ công): `p2p-core` (`iroh` QUIC + SQLCipher) · `src-tauri` (Tauri v2) · `src-ui` (Leptos 0.8 CSR → WebAssembly).

---

## 1. Tính năng chính

- **Nhắn tin 1-1 offline-first:** Lưu hàng đợi gửi (outbox) bền vững trong SQLCipher trước khi gửi; đồng hồ logic lai (HLC) có kẹp độ lệch chống giả mạo thời gian; xác nhận `Delivered` / `Read`; chống trùng idempotent; tự gửi lại khi đối tác trực tuyến.
- **Truyền tệp dung lượng lớn Zero-OOM, thư mục & đa người nhận:** Đọc/ghi luồng 64 KiB (không nạp tệp vào RAM kể cả phía UI/WASM); băm SHA-256 theo block 1 MiB + toàn tệp; tạm dừng/tiếp tục (resume) ở mức block; tệp `.part` + đổi tên nguyên tử; làm sạch tên tệp & đường dẫn tương đối chống path traversal; **truyền cả thư mục** (bỏ qua symlink), **gửi tệp tới nhiều người** (băm 1 lần qua cache, gom theo `batch_id`), và **giới hạn băng thông gửi/nhận tùy chỉnh** trong Cài đặt (Token Bucket hot-reload).
- **Chat nhóm E2EE & Đồng bộ đa thiết bị:** Tách `AccountId` (khóa Ed25519 gốc) khỏi `DeviceId` (`EndpointId`), lưu bền vững khóa tài khoản & X25519 trong OS keyring; ký/xác minh `DeviceCertificate` & thu hồi thiết bị (`DeviceRevocation`); E2EE tầng ứng dụng bằng **Double Ratchet (X25519 + XChaCha20-Poly1305) + Sender Keys (HMAC-SHA256 + Ed25519)** kèm trừu tượng hóa nút trung gian không tin cậy (`UntrustedMailbox`) để chat nhóm offline-first và đồng bộ lịch sử/trạng thái đọc idempotent giữa các thiết bị liên kết.
- **Cập nhật tự động & Ký mã ứng dụng:** Tích hợp `tauri-plugin-updater` + `tauri-plugin-process` với xác minh chữ ký Minisign, tự động chặn khởi động lại khi đang có phiên truyền tệp hoạt động, và workflow CI phát hành đa nền tảng ([.github/workflows/release.yml](.github/workflows/release.yml)).
- **Mạng LAN & Internet:** Một kết nối QUIC duy nhất mỗi cặp peer (`/rustp2p/1`) qua `iroh = 1.6.0` (hole punching + relay dự phòng + tìm thiết bị trong LAN bằng mDNS); ưu tiên stream Control cao hơn stream File để tin nhắn không bị nghẽn khi đang truyền tệp.
- **Bảo mật & Quyền riêng tư:**
  - Chỉ thiết bị trong danh bạ (đã pairing qua ticket dùng một lần) mới được kết nối.
  - Xác minh danh tính bằng **Safety Number** (30 chữ số + mã QR SVG).
  - Khóa Ed25519 và khóa DB SQLCipher lưu trong OS keyring (có fallback mã hóa Argon2id + XChaCha20-Poly1305).
  - Tauri v2 CSP chặt, quyền tối thiểu (`core:default`, `dialog:allow-open`), không cấp quyền đọc/ghi filesystem cho webview.
  - Log xoay vòng hằng ngày (`tracing-appender`) và tính năng **Xuất log chẩn đoán** tự động lọc ticket, chuỗi hex dài và đường dẫn người dùng.
- **Trải nghiệm desktop:** Đa ngôn ngữ **Tiếng Việt / English** (mặc định theo hệ điều hành), giao diện tối dùng biến CSS, **System Tray** chạy nền khi đóng cửa sổ.

> **Lưu ý về mô hình mối đe dọa:** RustP2P bảo vệ dữ liệu trên đường truyền (TLS 1.3 / Ed25519) và chống tráo khóa ban đầu (Safety Number), nhưng **không** bảo vệ trước trường hợp máy tính của người dùng đã bị chiếm quyền kiểm soát (compromised host), và **không** che giấu metadata (ai kết nối với ai) trước máy chủ relay.

---

## 2. Yêu cầu hệ thống

- **Rust toolchain:** Rust stable ≥ 1.94 kèm target `wasm32-unknown-unknown`:
  ```bash
  rustup target add wasm32-unknown-unknown
  ```
- **Công cụ build UI & đóng gói:**
  ```bash
  cargo install --locked trunk tauri-cli
  ```
- **Phụ thuộc theo hệ điều hành:**
  - **Windows:** WebView2 Runtime (có sẵn trên Windows 10/11). Nếu dùng toolchain MinGW (`x86_64-pc-windows-gnu`), cần OpenSSL (`OPENSSL_DIR`) và `CARGO_TARGET_DIR` ở đường dẫn không có dấu cách để `windres` biên dịch tài nguyên Windows.
  - **Linux (Ubuntu/Debian):**
    ```bash
    sudo apt-get update
    sudo apt-get install -y libwebkit2gtk-4.1-dev libappindicator3-dev librsvg2-dev patchelf
    ```
  - **macOS:** Xcode Command Line Tools (`xcode-select --install`).

---

## 3. Build, chạy thử & đóng gói

### 3.1 Build giao diện WASM (`src-ui`)
```bash
cd src-ui
trunk build
cd ..
```

### 3.2 Chạy chế độ phát triển (`cargo tauri dev`)
```bash
cargo tauri dev
```
*(Trên Windows MinGW khi repo nằm trong thư mục có dấu cách, đặt `CARGO_TARGET_DIR` sang đường dẫn không dấu cách trước khi chạy, ví dụ `$env:CARGO_TARGET_DIR='C:\Users\Grey\DOWNLO~1\SCHEDU~1\target'`.)*

### 3.3 Chạy 2 instance độc lập trên cùng 1 máy (demo Pairing → Chat → Truyền tệp → Safety Number)
Dùng biến môi trường `RUSTP2P_PROFILE` để tách riêng thư mục dữ liệu và keyring cho mỗi instance:

```powershell
# Cửa sổ 1 (Alice)
$env:RUSTP2P_PROFILE='alice'
cargo tauri dev

# Cửa sổ 2 (Bob)
$env:RUSTP2P_PROFILE='bob'
cargo tauri dev
```

### 3.4 Đóng gói phát hành (`cargo tauri build`)
```bash
cd src-ui && trunk build && cd ..
cargo tauri build
```

---

## 4. Hướng dẫn sử dụng nhanh

1. **Kết bạn (Pairing):**
   - Máy A bấm **Ticket của tôi** → tạo ticket (mặc định chỉ chứa `EndpointId` + relay để tránh lộ IP; có thể bật *"Kèm địa chỉ IP trực tiếp"* nếu dùng LAN không có Internet) → sao chép chuỗi ticket hoặc đưa mã QR.
   - Máy B bấm **Thêm bạn** → dán ticket → bấm **Kết nối & Kết bạn**.
   - Máy A thấy hộp thoại yêu cầu kết bạn → bấm **Chấp nhận**.
2. **Xác minh bảo mật (Safety Number):**
   - Mở hội thoại với đối tác → bấm **Xác minh bảo mật**.
   - Hai máy so khớp 30 chữ số (hoặc mã QR) qua kênh ngoài; khi trùng khớp bấm **Đã xác minh** (`Verified`).
3. **Nhắn tin & Truyền tệp:**
   - Nhập tin nhắn (`Enter` gửi, `Shift+Enter` xuống dòng). Nếu đối tác ngoại tuyến, tin lưu vào outbox và tự gửi khi trực tuyến.
   - Bấm **Đính kèm tệp** hoặc kéo-thả tệp trực tiếp vào cửa sổ để gửi. Dùng **Tạm dừng / Tiếp tục / Hủy** và **Mở thư mục** ngay tại khay truyền tệp.
4. **Cài đặt & Xuất log chẩn đoán:**
   - Bấm **Cài đặt** ở góc trên bên trái để đổi tên hiển thị, thư mục tải xuống, bật/tắt mDNS, ngôn ngữ (`Theo hệ điều hành` / `Tiếng Việt` / `English`), số tệp truyền song song, thời hạn dọn `.part` mồ côi, chế độ thu nhỏ xuống khay hệ thống, và bấm **Xuất log chẩn đoán** để tạo tệp log đã lọc dữ liệu nhạy cảm.

---

## 5. Kiểm thử & CI

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p shared -p src-ui --target wasm32-unknown-unknown -- -D warnings
cargo test --workspace
```

---

## 6. Trạng thái Roadmap (Giai đoạn 9–11 đã hoàn thành)

- [x] **Giai đoạn 9:** Truyền cả thư mục, gửi tệp tới nhiều người (fan-out băm 1 lần), và giới hạn băng thông gửi/nhận tùy chỉnh trong UI.
- [x] **Giai đoạn 10:** Cập nhật tự động (`tauri-plugin-updater` + `tauri-plugin-process`) kèm bảo vệ phiên truyền tệp và workflow ký mã/phát hành `.github/workflows/release.yml`.
- [x] **Giai đoạn 11:** Tách `AccountId`/`DeviceId` lưu bền vững trong keyring, E2EE tầng ứng dụng (Double Ratchet + Sender Keys), chat nhóm offline-first, đồng bộ đa thiết bị và UI quản lý nhóm/thiết bị liên kết.
- [ ] **Trước khi phát hành chính thức:** Điền `plugins.updater.pubkey` thật (`cargo tauri signer generate`), cấu hình GitHub Secrets ký mã, và (tùy chọn) triển khai adapter `HttpMailbox` nối tới máy chủ mailbox nếu cần đồng bộ offline qua Internet.
