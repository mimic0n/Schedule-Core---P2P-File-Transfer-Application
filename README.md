# RustP2P v2 — Ứng dụng Desktop P2P Nhắn tin & Truyền tệp lớn

> Ứng dụng desktop ngang hàng (P2P) xây dựng 100% bằng **Rust** (không viết JavaScript/TypeScript thủ công): `p2p-core` (`iroh` QUIC + SQLCipher) · `mailbox-server` (Untrusted E2EE HTTP Mailbox + SQLite) · `src-tauri` (Tauri v2) · `src-ui` (Leptos 0.8 CSR → WebAssembly).

---

## 1. Tính năng chính

- **Nhắn tin 1-1 offline-first:** Lưu hàng đợi gửi (outbox) bền vững trong SQLCipher trước khi gửi; đồng hồ logic lai (HLC) có kẹp độ lệch chống giả mạo thời gian; xác nhận `Delivered` / `Read`; chống trùng idempotent; tự gửi lại khi đối tác trực tuyến.
- **Truyền tệp dung lượng lớn Zero-OOM, thư mục & đa người nhận:** Đọc/ghi luồng 64 KiB (không nạp tệp vào RAM kể cả phía UI/WASM); băm SHA-256 theo block 1 MiB + toàn tệp; tạm dừng/tiếp tục (resume) ở mức block; tệp `.part` + đổi tên nguyên tử; làm sạch tên tệp & đường dẫn tương đối chống path traversal; **truyền cả thư mục** (bỏ qua symlink), **gửi tệp tới nhiều người** (băm 1 lần qua cache, gom theo `batch_id`), và **giới hạn băng thông gửi/nhận tùy chỉnh** trong Cài đặt (Token Bucket hot-reload).
- **Chat nhóm E2EE & Đồng bộ đa thiết bị:** Tách `AccountId` (khóa Ed25519 gốc) khỏi `DeviceId` (`EndpointId`), lưu bền vững khóa tài khoản & X25519 trong OS keyring; ký/xác minh `DeviceCertificate` & thu hồi thiết bị (`DeviceRevocation`); E2EE tầng ứng dụng bằng **Double Ratchet (X25519 + XChaCha20-Poly1305) + Sender Keys (HMAC-SHA256 + Ed25519)**; hỗ trợ chuyển tiếp tin nhóm trong mô hình hình sao (`A↔B`, `A↔C`) và tích hợp sẵn **Untrusted HTTP Mailbox Server** (`crates/mailbox-server` + `HttpMailbox`) để chat nhóm offline-first & đồng bộ đa thiết bị ngay cả khi người gửi/người nhận tắt máy lệch pha (server chỉ lưu gói tin mã hóa, không đọc được nội dung hay tên nhóm).
- **Cập nhật tự động & Ký mã ứng dụng:** Tích hợp `tauri-plugin-updater` + `tauri-plugin-process` với xác minh chữ ký Minisign, tự động chặn khởi động lại khi đang có phiên truyền tệp hoạt động, và workflow CI phát hành đa nền tảng ([.github/workflows/release.yml](.github/workflows/release.yml)).
- **Mạng LAN & Internet:** Một kết nối QUIC duy nhất mỗi cặp peer (`/rustp2p/1`) qua `iroh = 1.6.0` (hole punching + relay dự phòng + tìm thiết bị trong LAN bằng mDNS); ưu tiên stream Control cao hơn stream File để tin nhắn không bị nghẽn khi đang truyền tệp; hỗ trợ **Quanh đây (LAN Nearby)** tự hiển thị đồng nghiệp cùng mạng cục bộ (Tên + 8 ký tự ID) và kết bạn 1 chạm không cần copy/dán ticket (có công tắc bật/tắt trong Cài đặt).
- **Bảo mật & Quyền riêng tư:**
  - Chỉ thiết bị trong danh bạ (đã pairing qua ticket dùng một lần) mới được kết nối.
  - Xác minh danh tính bằng **Safety Number** (30 chữ số + mã QR SVG).
  - Khóa Ed25519 và khóa DB SQLCipher lưu trong OS keyring (có fallback mã hóa Argon2id + XChaCha20-Poly1305).
  - Tauri v2 CSP chặt, quyền tối thiểu (`core:default`, `dialog:allow-open`), không cấp quyền đọc/ghi filesystem cho webview.
  - Log xoay vòng hằng ngày (`tracing-appender`) và tính năng **Xuất log chẩn đoán** tự động lọc ticket, chuỗi hex dài và đường dẫn người dùng.
- **Trải nghiệm desktop & UI hiện đại:**
  - Đa ngôn ngữ **Tiếng Việt / English** và giao diện **Tối / Sáng / Theo hệ điều hành** (`Dark` / `Light` / `System`) dùng biến CSS.
  - **Khung chat gọn gàng:** Hiển thị tên thật của thành viên trong chat nhóm; dấu phân cách theo ngày; thời gian và trạng thái (`Pending` / `Sent` / `Delivered` / `Read` / `Retry`) tách bên dưới bong bóng tin nhắn; nút **`...` nổi bên cạnh tin nhắn khi di chuột** cho thao tác **Trả lời (Reply)** và **Sao chép (Copy)**; nút cuộn nhanh xuống cuối hội thoại và tìm kiếm nhanh (**`Ctrl+K`**).
  - **Thanh thao tác bằng biểu tượng (Icon Toolbar):** Các nút **Gửi tệp**, **Gửi thư mục**, **Gửi nhiều người**, **Gửi tin nhắn** và **Cài đặt** hiển thị bằng icon SVG sắc nét kèm badge tên nổi khi di chuột; hỗ trợ gửi tệp/thư mục và kéo-thả trực tiếp trong cả **chat 1-1 lẫn chat nhóm**.
  - **System Tray** chạy nền khi đóng cửa sổ.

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

### 3.3 Chạy nhiều instance độc lập trên cùng 1 máy (Alice / Bob / Charlie)
Dùng biến môi trường `RUSTP2P_PROFILE` để tách riêng thư mục dữ liệu và OS keyring cho mỗi instance.

> **Lưu ý trên Windows:** Không nên chạy nhiều lệnh `cargo tauri dev` cùng lúc trên chung một thư mục `target` (sẽ gặp lỗi khóa file `os error 32`). Thay vào đó, hãy **build 1 lần duy nhất** bằng `cargo build -p rustp2p-desktop` (đã bật sẵn `custom-protocol` để nhúng trực tiếp giao diện `src-ui/dist` cục bộ), rồi chạy trực tiếp file `.exe` ở nhiều cửa sổ PowerShell:

```powershell
# 1. Tắt các tiến trình cũ (kể cả đang ẩn dưới System Tray) & build 1 lần
Stop-Process -Name rustp2p-desktop -Force -ErrorAction SilentlyContinue
$env:OPENSSL_NO_VENDOR='1'; $env:OPENSSL_DIR='C:\Strawberry\c'; $env:OPENSSL_STATIC='1'
cd src-ui; trunk build --release; cd ..
cargo build -p rustp2p-desktop

# 2. Mở 3 cửa sổ PowerShell chạy song song
# Cửa sổ 1 (Alice)
$env:RUSTP2P_PROFILE='alice'; .\target\debug\rustp2p-desktop.exe

# Cửa sổ 2 (Bob)
$env:RUSTP2P_PROFILE='bob'; .\target\debug\rustp2p-desktop.exe

# Cửa sổ 3 (Charlie)
$env:RUSTP2P_PROFILE='charlie'; .\target\debug\rustp2p-desktop.exe
```

### 3.4 Chạy Untrusted E2EE Mailbox Server (chat nhóm offline-first)
Nếu muốn các thành viên nhóm vẫn nhận được lời mời nhóm và tin nhắn kể cả khi người gửi đã tắt máy trước khi người nhận bật máy, bạn có thể chạy thêm máy chủ Mailbox trung gian mù (`crates/mailbox-server`, chỉ lưu ciphertext E2EE và `DeviceCertificate` công khai trong SQLite):

```powershell
# 1. Build & chạy Mailbox Server (mặc định lắng nghe tại http://127.0.0.1:8787, lưu DB tại mailbox.db)
cargo build -p mailbox-server
.\target\debug\rustp2p-mailbox.exe
```
*(Có thể tùy chỉnh bằng `$env:MAILBOX_BIND='0.0.0.0:8787'` và `$env:MAILBOX_DB='mailbox.db'`.)*

Sau đó kết nối các cửa sổ ứng dụng tới Mailbox Server bằng **1 trong 2 cách**:
- **Cách 1 (Trong giao diện):** Mở **Cài đặt** → nhập `http://127.0.0.1:8787` vào ô **Địa chỉ Mailbox Server** → bấm **Lưu** (áp dụng ngay, tự đồng bộ mỗi 3 giây).
- **Cách 2 (Biến môi trường):** Đặt `$env:RUSTP2P_MAILBOX_URL='http://127.0.0.1:8787'` trước khi chạy `rustp2p-desktop.exe`.

### 3.5 Đóng gói phát hành (`cargo tauri build`)
```bash
cd src-ui && trunk build --release && cd ..
cargo tauri build
```

---

## 4. Hướng dẫn sử dụng nhanh

1. **Kết bạn (Pairing):**
   - **Qua mạng cục bộ (LAN Nearby — 1 chạm):** Khi 2 máy cùng mạng LAN/Wi-Fi công ty (và bật **Quanh đây (LAN)** trong Cài đặt), máy chưa kết bạn sẽ tự hiện ở mục **Quanh đây (LAN)** trên Sidebar (kèm Tên + 8 ký tự ID). Bấm **Kết nối** → máy kia bấm **Chấp nhận** là nhắn tin/gửi tệp ngay (trạng thái `Unverified`, vẫn có Safety Number để đối chiếu).
   - **Qua Internet (Ticket dùng 1 lần):** Máy A bấm **Ticket của tôi** → tạo ticket (mặc định chỉ chứa `EndpointId` + relay để tránh lộ IP; có thể bật *"Kèm địa chỉ IP trực tiếp"* nếu dùng LAN không có Internet) → sao chép chuỗi ticket hoặc đưa mã QR. Máy B bấm **Thêm bạn** → dán ticket → bấm **Kết nối & Kết bạn** → Máy A bấm **Chấp nhận**.
2. **Xác minh bảo mật (Safety Number):**
   - Mở hội thoại với đối tác → bấm **Xác minh bảo mật**.
   - Hai máy so khớp 30 chữ số (hoặc mã QR) qua kênh ngoài; khi trùng khớp bấm **Đã xác minh** (`Verified`).
3. **Nhắn tin, Chat nhóm & Truyền tệp:**
   - Nhập tin nhắn (`Enter` gửi, `Shift+Enter` xuống dòng; bấm nút biểu tượng gửi hoặc `Ctrl+K` để tìm nhanh liên hệ/nhóm). Di chuột vào tin nhắn và bấm nút **`...`** bên cạnh để **Trả lời (Reply)** hoặc **Sao chép (Copy)**. Nếu đối tác ngoại tuyến, tin lưu vào outbox và tự gửi khi trực tuyến.
   - Bấm biểu tượng **Đính kèm tệp** / **Gửi thư mục** / **Gửi nhiều người** (di chuột vào icon để xem tên chức năng) hoặc kéo-thả tệp/thư mục trực tiếp vào cửa sổ trong cả **chat 1-1** và **chat nhóm**. Dùng **Tạm dừng / Tiếp tục / Hủy** và **Mở thư mục** ngay tại khay truyền tệp.
4. **Cài đặt, Giao diện & Xuất log chẩn đoán:**
   - Bấm biểu tượng bánh răng (**Cài đặt**) ở góc trên bên trái để đổi tên hiển thị, thư mục tải xuống, bật/tắt mDNS, ngôn ngữ (`Theo hệ điều hành` / `Tiếng Việt` / `English`), giao diện (`Tối` / `Sáng` / `Theo hệ điều hành`), giới hạn băng thông gửi/nhận, địa chỉ **Mailbox Server**, số tệp truyền song song, thời hạn dọn `.part` mồ côi, chế độ thu nhỏ xuống khay hệ thống, kiểm tra cập nhật và bấm **Xuất log chẩn đoán** để tạo tệp log đã lọc dữ liệu nhạy cảm.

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
- [x] **Giai đoạn 11 & Untrusted Mailbox Server:** Tách `AccountId`/`DeviceId` lưu bền vững trong keyring, E2EE tầng ứng dụng (Double Ratchet + Sender Keys), chat nhóm offline-first (tự kết nối lại qua discovery, chuyển tiếp topo hình sao), đồng bộ đa thiết bị, UI quản lý nhóm/thiết bị liên kết, và **Untrusted HTTP Mailbox Server** (`crates/mailbox-server` + `HttpMailbox` + cấu hình `mailbox_url` trong Cài đặt).
- [x] **Hoàn thiện UX/UI (QoL Pack):** Giao diện Tối/Sáng/Hệ thống, tên hiển thị thành viên trong chat nhóm, tách thời gian/trạng thái xuống dưới bong bóng tin nhắn, menu `...` nổi khi di chuột (Reply/Copy), gửi tệp/thư mục & kéo-thả trong chat nhóm, thanh nút icon SVG kèm tooltip badge nổi và tìm kiếm nhanh `Ctrl+K`.
- [ ] **Trước khi phát hành chính thức:** Điền `plugins.updater.pubkey` thật (`cargo tauri signer generate`) và cấu hình GitHub Secrets ký mã cho workflow `.github/workflows/release.yml`.
