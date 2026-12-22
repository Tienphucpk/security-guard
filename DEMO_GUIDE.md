# HƯỚNG DẪN THỰC NGHIỆM VÀ DEMO TOÀN DIỆN
## SECURITY GUARD — Giám sát và phát hiện hành vi bất thường trên website qua nhật ký truy cập

> **Cẩm nang hỗ trợ Demo & Bảo vệ Đồ án**  
> Trọng tâm báo cáo gồm **Brute Force**, **SQL Injection**, **XSS** và **các yêu cầu HTTP bất thường**. Với mỗi nhóm, trình bày mẫu truy cập bình thường, dấu hiệu quan sát được trong nhật ký và bằng chứng tương ứng trên dashboard. Dùng phiên **nopCommerce** để minh họa hành vi lặp qua nhiều request. Ca HIGH trên **Enforcement Lab** dùng luật kiểm thử định trước (`LAB_HIGH_MARKER`) để minh họa phản ứng chặn; kết quả này không dùng để tính độ chính xác phát hiện của bốn nhóm.  
> Tài liệu đi kèm: [Lý thuyết Hoạt động (THEORY_OF_OPERATION.md)](./THEORY_OF_OPERATION.md) | [Docker HTTPS](./docs/setup/docker-https.md) | [nopCommerce Benchmark](./docs/setup/nopcommerce-benchmark.md) | [Demo Kali 403](./docs/setup/kali-enforce.md) | [Ablation v2](./docs/advanced-defense/benchmark-v2.md)

---

## 📌 MỤC LỤC
1. [Demo Nhanh 4 Nhóm Từ Nhật Ký Truy Cập (Docker Compose — Khuyến Nghị)](#1-demo-nhanh-4-nhóm-từ-nhật-ký-truy-cập-docker-compose--khuyến-nghị)
2. [Thông Số Kiến Trúc, Cổng Dịch Vụ & 2 Chế Độ Khởi Chạy](#2-thông-số-kiến-trúc-cổng-dịch-vụ--2-chế-độ-khởi-chạy)
3. [Lộ Trình Thuyết Trình Đề Xuất (10–15 Phút)](#3-lộ-trình-thuyết-trình-đề-xuất-1015-phút)
4. [Kịch Bản 1: Giám Sát Đa Website & Kiểm Tra Kết Nối (Health Check)](#4-kịch-bản-1-giám-sát-đa-website--kiểm-tra-kết-nối-health-check)
5. [Kịch Bản 2: Phát Hiện Tấn Công Thời Gian Thực Trên Docker Labs (+ Chống Né Tránh)](#5-kịch-bản-2-phát-hiện-tấn-công-thời-gian-thực-trên-docker-labs--chống-né-tránh)
6. [Kịch Bản 3: Phân Tích Phiên Ngữ Cảnh & Benchmark Trên nopCommerce](#6-kịch-bản-3-phân-tích-phiên-ngữ-cảnh--benchmark-trên-nopcommerce)
7. [Kịch Bản 4: Xem Bằng Chứng, Machine Learning & Quy Trình Xử Lý SOC](#7-kịch-bản-4-xem-bằng-chứng-machine-learning--quy-trình-xử-lý-soc)
8. [Kịch Bản 5: Phòng Thủ Chủ Động (ENFORCE Mode — Chặn 403 & Demo Kali VMnet1)](#8-kịch-bản-5-phòng-thủ-chủ-động-enforce-mode--chặn-403--demo-kali-vmnet1)
9. [Kịch Bản 6: Chính Sách Chặn Quản Trị (Policy Engine) & Phân Quyền RBAC](#9-kịch-bản-6-chính-sách-chặn-quản-trị-policy-engine--phân-quyền-rbac)
10. [Kịch Bản 7: Phòng Thủ Thích Ứng, Chuỗi Chứng Cứ & Benchmark / Ablation v2](#10-kịch-bản-7-phòng-thủ-thích-ứng-chuỗi-chứng-cứ--benchmark--ablation-v2)
11. [Bộ Lệnh Bắn Test Nhanh Bằng PowerShell / cURL (Dự Phòng)](#11-bộ-lệnh-bắn-test-nhanh-bằng-powershell--curl-dự-phòng)
12. [Bộ Câu Hỏi Phản Biện Thường Gặp & Gợi Ý Trả Lời (Q&A)](#12-bộ-câu-hỏi-phản-biện-thường-gặp--gợi-ý-trả-lời-qa)
13. [Dừng Hệ Thống & Khắc Phục Sự Cố Thường Gặp (Troubleshooting)](#13-dừng-hệ-thống--khắc-phục-sự-cố-thường-gặp-troubleshooting)

---

## 1. DEMO NHANH 4 NHÓM TỪ NHẬT KÝ TRUY CẬP (DOCKER COMPOSE — KHUYẾN NGHỊ)

Mở PowerShell trên Windows tại thư mục repo khi Docker Compose đang chạy. Chạy từng dòng để quan sát từng nhóm độc lập. Script chỉ gửi nhật ký tổng hợp vào API thu nhận nội bộ; mỗi lần chạy có mã request mới và in số cảnh báo thực tế trong PostgreSQL.

```powershell
Set-Location -LiteralPath 'D:\BM&ATTT\security-guard'
docker compose exec -T web-app node src/scripts/demo-access-logs.js brute
docker compose exec -T web-app node src/scripts/demo-access-logs.js sql
docker compose exec -T web-app node src/scripts/demo-access-logs.js xss
docker compose exec -T web-app node src/scripts/demo-access-logs.js traffic
```

| Ca | Đối chứng và dấu hiệu | Kết quả mong đợi với cấu hình mặc định |
|---|---|---|
| `brute` | Một lần đăng nhập thành công rồi 5 bản ghi `POST /login` trả `401` từ cùng IP trong 300 giây | Bản ghi 401 thứ 5 kích hoạt `RULE-BF-001`, 70 điểm (`HIGH`) |
| `sql` | Tìm kiếm thông thường rồi 1 URL chứa chỉ dấu tên lược đồ SQL | `RULE-SQLI-001`, 80 điểm (mức tổng hợp `CRITICAL`) |
| `xss` | Tìm kiếm thông thường rồi 1 URL chứa dấu đóng thẻ script đã mã hóa, không có mã thực thi | `RULE-XSS-001`, 75 điểm (`HIGH`) |
| `traffic` | 101 bản ghi `GET` cùng IP trong 20 giây theo thời gian trong log | 100 bản ghi đầu chưa vượt ngưỡng; bản ghi thứ 101 kích hoạt `RULE-TRAFFIC-001`, 40 điểm (`MEDIUM`) |

**Đối chiếu trên Dashboard**:
- Đăng nhập [Dashboard HTTPS](https://localhost/), tải lại trang và mở **Quản Lý Cảnh Báo An Ninh**.
- Chọn website **Research · Synthetic access logs** và **Nhóm phát hiện**.
- Mở chi tiết dòng có số cảnh báo mà script vừa in; đối chiếu `Request ID`, `HTTP status`, luật, lý do, điểm luật và mức cảnh báo tổng hợp.
- *Ghi chú phạm vi*: Các ca trên xác nhận chức năng với đầu vào đã biết, chưa đo precision/recall trên lưu lượng thực. Phát lại log phục vụ giám sát, không trả quyết định chặn cho website. Bộ đếm theo cửa sổ thời gian nằm trong bộ nhớ của từng tiến trình `detection-engine`.

---

## 2. THÔNG SỐ KIẾN TRÚC, CỔNG DỊCH VỤ & 2 CHẾ ĐỘ KHỞI CHẠY

### 2.1. Chế độ A — Docker Compose + Caddy HTTPS (`443/tcp`, Khuyến nghị)
Chỉ công bố cổng `443` trên `127.0.0.1` (và VMnet1 khi bật Kali Lab). Chi tiết xem [docs/setup/docker-https.md](./docs/setup/docker-https.md).

```powershell
Set-Location -LiteralPath 'D:\BM&ATTT\security-guard'
node scripts/setup/prepare-docker.cjs
docker compose up -d --build --wait
docker compose ps
```

| Dịch vụ (Docker HTTPS) | Địa chỉ truy cập | Ghi chú |
|---|---|---|
| **Dashboard & API/SSE** | `https://localhost/` | Dùng chung origin HTTPS, cookie phiên quản trị cô lập |
| **Gateway Health** | `https://gateway.localhost/health` | Hostname riêng để cô lập nội dung website proxy |
| **nopCommerce Benchmark** | `https://nopcommerce.localhost/` | Bật kèm `-f docker-compose.nopcommerce.yml` |
| **Kali Enforcement Labs** | `https://enforce.test/`, `https://juice.test/`, `https://dvwa.test/` | Phục vụ qua VMnet1 (`192.168.235.1:443`) kèm `-f docker-compose.enforce.yml` |

### 2.2. Chế độ B — Chạy trực tiếp trên Windows Native (HTTP Localhost)
```powershell
Set-Location -LiteralPath 'D:\BM&ATTT\security-guard'
.\scripts\start\start-all.bat
```
*(Khởi động 4 cửa sổ console: Detection Engine `:5000`, Web App `:3000`, Dashboard `:5173`, Monitoring Gateway `:8080`)*.

| Thành phần (Native Windows) | Địa chỉ truy cập | Công nghệ & Tài khoản |
|---|---|---|
| **Dashboard Quản Trị** | `http://localhost:5173` | React 18 + Vite 5<br>• Admin: `admin` / `Admin@123456`<br>• Analyst: `analyst` / `Analyst@123456` |
| **Monitoring Gateway (WAF Proxy)** | `http://localhost:8080` | Node.js Reverse Proxy (Health: `/health`) |
| **Web App Backend API** | `http://localhost:3000` | Node.js Express + PostgreSQL + SSE Stream |
| **Detection & ML Engine** | `http://localhost:5000/docs` | Python 3 + **FastAPI / Uvicorn** + Isolation Forest v1.0.0 |
| **OWASP Juice Shop** | `http://localhost:8080/site/owasp_juice_shop/` | Docker Container (`:4101`) — Node.js / Angular SPA |
| **DVWA** | `http://localhost:8080/site/dvwa/login.php` | Docker Container (`:4102`) — PHP/MySQL (`admin` / `password`) |
| **OWASP WebGoat** | `http://localhost:8080/site/owasp_webgoat/WebGoat` | Docker Container (`:4103`) — Java Spring Boot |
| **OWASP WebWolf** | `http://localhost:8080/site/owasp_webwolf/WebWolf` | Docker Container (`:9091`) — Java Spring Boot |

### Bố cục màn hình đề xuất khi thuyết trình
- **Nửa màn hình TRÁI**: Trình duyệt mở mục tiêu demo (DVWA / nopCommerce / Terminal Kali hoặc PowerShell).
- **Nửa màn hình PHẢI**: Trình duyệt mở Security Dashboard (`https://localhost/` hoặc `http://localhost:5173`).

---

## 3. LỘ TRÌNH THUYẾT TRÌNH ĐỀ XUẤT (10–15 PHÚT)

| Thời lượng | Nội dung trình diễn | Điểm nhấn cần nhấn mạnh |
|---|---|---|
| **0:00 – 2:30** | **Demo 4 nhóm cốt lõi từ Access Logs (Mục 1)** | Chạy `demo-access-logs.js` cho `brute`, `sql`, `xss`, `traffic` $\rightarrow$ đối chiếu ngay Request ID, Rule ID, điểm số trên Dashboard. |
| **2:30 – 5:30** | **Phát hiện thực tế trên Docker Labs & Anti-Evasion (Mục 5)** | Bắn SQLi, XSS, Command Injection, Path Traversal và payload mã hóa lồng `%2527` + `UN/**/ION` qua Gateway; Toast SSE nhảy tức thì. |
| **5:30 – 8:00** | **Phân tích phiên ngữ cảnh nopCommerce (Mục 6)** | Chạy `verify-nopcommerce-sessions.cjs` $\rightarrow$ mở mục **Phiên tìm kiếm và xem sản phẩm trên nopCommerce** xem dòng thời gian 45 giây của phiên bình thường vs bất thường. |
| **8:00 – 11:00** | **Phòng thủ chủ động `ENFORCE` 403 & Kali/DVWA High (Mục 8)** | Chặn `403 Forbidden` ngay tại Gateway (từ trình duyệt hoặc Kali VMnet1 `/demo/high` & DVWA Brute Force High) trong khi request sạch vẫn trả `200`; đối chiếu `X-Request-Id` và `trigger_request_id`. |
| **11:00 – 12:30** | **Custom Policy & Phân quyền RBAC (Mục 9)** | So sánh quyền `ADMIN` vs `ANALYST` (Read-Only, ẩn nút quản trị và chặn API mutation bằng `403`). |
| **12:30 – 15:00** | **Chuỗi chứng cứ & Kết quả Ablation v2 (Mục 10)** | Trình bày bảng truy vết `Detection Evidence`, giải thích công thức hợp lực và kết quả Ablation v2 (Average Precision `90.88% → 96.63%`, `0/1.573` cảnh báo nhầm & chặn nhầm). |

---

## 4. KỊCH BẢN 1: GIÁM SÁT ĐA WEBSITE & KIỂM TRA KẾT NỐI (HEALTH CHECK)

1. Đăng nhập Dashboard bằng tài khoản **`admin`**.
2. Kiểm tra 5 chỉ báo trên thanh **System Status** (**Web Application**, **Detection Engine**, **PostgreSQL Database**, **Machine Learning (ML)**, **Monitoring Gateway**) đều **Online** cùng nhãn **`Live SSE Stream`**.
3. Chuyển sang tab **`🌐 Giám Sát Website`**:
   - Quan sát danh sách website đang quản lý (Docker Labs, nopCommerce, Enforcement Lab, Synthetic access logs).
   - Bấm **"🩺 Kiểm tra kết nối"** (`POST /api/websites/:id/verify`) trên thẻ **DVWA** $\rightarrow$ xác nhận trạng thái **`● HEALTHY`** kèm độ trễ đo thực tế.
   - Bấm **"🚀 Mở qua Gateway"** để tương tác có giám sát.

---

## 5. KỊCH BẢN 2: PHÁT HIỆN TẤN CÔNG THỜI GIAN THỰC TRÊN DOCKER LABS (+ CHỐNG NÉ TRÁNH)

Đảm bảo **DVWA** ở chế độ **`👁️ MONITOR_ONLY`**. Đăng nhập DVWA (`admin` / `password`), vào **DVWA Security** $\rightarrow$ chọn **Low** $\rightarrow$ **Submit**.

1. **SQL Injection (`RULE-SQLI-001`, 80 điểm, `CRITICAL`)**:
   - Vào **SQL Injection**, nhập `1' OR '1'='1` hoặc `1' UNION SELECT null, user() #` $\rightarrow$ bấm **Submit**.
   - Quan sát Toast đỏ SSE và dòng cảnh báo mới trên Dashboard.
2. **Cross-Site Scripting — Reflected XSS (`RULE-XSS-001`, 75 điểm, `HIGH`)**:
   - Vào **XSS (Reflected)**, nhập `<script>alert('Security-Guard-XSS')</script>` $\rightarrow$ bấm **Submit**.
3. **OS Command Injection (`RULE-CMDI-001`, 85 điểm, `CRITICAL`)**:
   - Vào **Command Injection**, nhập `127.0.0.1; whoami` (hoặc `127.0.0.1 && id`) $\rightarrow$ bấm **Submit**.
4. **Path Traversal / LFI (`RULE-TRAV-001`, 75 điểm, `HIGH`)**:
   - Truy cập: `http://localhost:8080/site/dvwa/vulnerabilities/fi/?page=../../../../etc/passwd`.
5. **Brute Force Login (`RULE-BF-001`, 70 điểm, `HIGH`)**:
   - Gửi sai mật khẩu liên tiếp 5 lần trong 300 giây (hoặc dùng kịch bản DVWA High ở Mục 8.2 / `demo-access-logs.js brute` ở Mục 1).
6. **Chống Né Tránh Đa Tầng — Anti-Evasion (Double URL Encoding & SQL Comment)**:
   - Dán URL có mã hóa lồng `%2527` và comment chẻ từ khóa `UN/**/ION SEL/**/ECT`:
     ```text
     http://localhost:8080/site/dvwa/vulnerabilities/sqli/?id=1%2527%20UN/**/ION%20SEL/**/ECT%20null,version()--&Submit=Submit
     ```
   - `requestNormalizer.js` tự giải mã 2 vòng và gộp từ khóa $\rightarrow$ vẫn bắt chính xác `SQL_INJECTION` (và chặn `403` khi bật `ENFORCE`).

---

## 6. KỊCH BẢN 3: PHÂN TÍCH PHIÊN NGỮ CẢNH & BENCHMARK TRÊN NOPCOMMERCE

> **Mục tiêu**: Minh họa phát hiện hành vi lặp bất thường qua nhiều request `GET 200` (không mang chữ ký SQLi/XSS) trong cửa sổ `45 giây`. Chi tiết cài đặt xem [docs/setup/nopcommerce-benchmark.md](./docs/setup/nopcommerce-benchmark.md).

1. **Khởi động kèm stack nopCommerce** (chế độ `MONITOR_ONLY`):
   ```powershell
   node scripts/setup/prepare-docker.cjs --nopcommerce
   docker compose -f docker-compose.yml -f docker-compose.nopcommerce.yml up -d --build --wait
   ```
2. **Kiểm thử 1 request tìm kiếm có chấm điểm**:
   ```powershell
   node scripts/benchmark/verify-nopcommerce.cjs
   ```
3. **Demo dòng thời gian theo phiên (Phiên bình thường vs Phiên bất thường)**:
   ```powershell
   node scripts/benchmark/verify-nopcommerce-sessions.cjs
   ```
   - Phiên bình thường: tìm kiếm 1 lần rồi mở sản phẩm $\rightarrow$ `ALLOW` (HTTP 200).
   - Phiên bất thường: luân phiên 2 từ khóa 4 lần trong cửa sổ 45 giây rồi mở sản phẩm $\rightarrow$ Gateway ghi **`MONITOR`** (vẫn trả HTTP 200), giải thích rõ mẫu lặp (`alternating_keywords` / `progress`).
4. **Quan sát trên Dashboard**:
   - Vào tab **🛡️ Phòng Thủ Thích Ứng**, cuộn đến mục **Phiên tìm kiếm và xem sản phẩm trên nopCommerce** (`NopCommerceSessions`).
   - Chọn mã phiên từ kết quả script để xem từng bước tìm kiếm/xem sản phẩm, quyết định và lý do cảnh báo.
5. *(Tùy chọn)* Chạy Benchmark A/B/C và so sánh 4 mô hình ngữ cảnh (`count`, `sequence`, `timed`, `progress`):
   ```powershell
   node scripts/benchmark/run-nopcommerce-session-abc.cjs
   node scripts/benchmark/run-nopcommerce-session-abc.cjs '.\reports\benchmark\context-progress.json' --context-progress
   ```

---

## 7. KỊCH BẢN 4: XEM BẰNG CHỨNG, MACHINE LEARNING & QUY TRÌNH XỬ LÝ SOC

1. Tại tab **🚨 Quản Lý Cảnh Báo**, bấm **"Chi tiết"** trên một cảnh báo bất kỳ:
   - Xem **Loại tấn công, Rule ID, Mức độ, Risk Score** và **Lý do phát hiện**.
   - Xem khối **Isolation Forest Anomaly**: *Model Version* (`1.0.0`), *ML Anomaly Score* (`0–100`), *Decision Raw Score* so với ngưỡng `-0.0256`.
   - Xem **HTTP Request Log liên kết**: `Log ID`, `Client IP`, `Method`, `Target URL`, `HTTP Status`, độ trễ phản hồi.
2. **Quy trình vòng đời chuẩn SOC** *(đăng nhập bằng `ADMIN`)*:
   - `NEW` $\xrightarrow{\text{✓ Tiếp nhận}}$ `ACKNOWLEDGED` $\xrightarrow{\text{✓ Giải quyết}}$ `RESOLVED` $\xrightarrow{\text{↺ Mở lại}}$ `NEW`.
   - Thử bộ lọc theo Website, Nhóm phát hiện, Mức độ, Trạng thái và phân trang.

---

## 8. KỊCH BẢN 5: PHÒNG THỦ CHỦ ĐỘNG (ENFORCE MODE — CHẶN 403 & DEMO KALI VMNET1)

### 8.1. Bật `ENFORCE` trực tiếp trên Dashboard (DVWA)
1. Tại tab **🌐 Giám Sát Website**, trên thẻ **DVWA**, bấm nút đỏ **`🛡️ ENFORCE`**.
2. Kiểm tra request sạch (VD: nhập User ID `1` hoặc mở trang chủ DVWA) $\rightarrow$ vẫn đi qua bình thường (`HTTP 200`).
3. Gửi lại payload SQLi `1' OR '1'='1` $\rightarrow$ Gateway **chặn cứng `403 Forbidden`** kèm header `X-Security-Guard-Enforced: BLOCK` và `X-Request-Id`, không chuyển gói tin tới container đích.
4. Đối chiếu bản ghi `BLOCKED` trong **Lịch sử Giám sát & Thực thi (Enforcement Audit Logs)** và tab **Phòng Thủ Thích Ứng**.

### 8.2. Demo chặn HTTP 403 từ Kali Linux qua VMnet1 & DVWA Brute Force mức High
*(Chi tiết thiết lập mạng VMnet1 và CA xem [docs/setup/kali-enforce.md](./docs/setup/kali-enforce.md))*.

1. **Khởi động stack kèm Enforcement Lab trên Windows**:
   ```powershell
   $env:KALI_LAB_IP = (Get-NetIPAddress -InterfaceAlias 'VMware Network Adapter VMnet1' -AddressFamily IPv4).IPAddress
   $compose = @('-f','docker-compose.yml','-f','docker-compose.nopcommerce.yml','-f','docker-compose.enforce.yml')
   docker compose @compose up -d --build
   docker compose @compose cp lab-edge:/data/caddy/pki/authorities/local/root.crt ./config/secrets/enforce-lab-ca.crt
   ```
2. **Gửi 2 request đối chứng từ máy Kali**:
   ```bash
   # Request sạch -> HTTP 200
   curl --noproxy '*' --cacert enforce-lab-ca.crt --resolve enforce.test:443:192.168.235.1 -i https://enforce.test/
   # Đường dẫn kiểm thử /demo/high -> Kích hoạt LAB_HIGH_MARKER (HIGH, 75đ) -> HTTP 403 + X-Request-Id
   curl --noproxy '*' --cacert enforce-lab-ca.crt --resolve enforce.test:443:192.168.235.1 -i https://enforce.test/demo/high
   ```
   - Dán `X-Request-Id` vào ô **Dán Request ID** trong tab **Phòng Thủ Thích Ứng** trên Dashboard để đối chiếu quyết định `BLOCK` và bằng chứng chấm điểm.
3. **Demo Form Brute Force gốc của DVWA ở mức High từ Firefox trên Kali (`https://dvwa.test/`)**:
   - Chọn **DVWA Security → High**, mở **Brute Force** và gửi sai 5 lần trong 300 giây:
     - Lượt thứ 5: phản hồi gắn `X-Security-Guard-Alert: RULE-BF-001` (`MONITOR`).
     - Lượt thứ 6 trở đi (trong 5 phút): Gateway chặn **`403 Forbidden`** (`BLOCK`), JSON trả cả `request_id` và `trigger_request_id` để đối chiếu cả 2 sự kiện trên Dashboard.

---

## 9. KỊCH BẢN 6: CHÍNH SÁCH CHẶN QUẢN TRỊ (POLICY ENGINE) & PHÂN QUYỀN RBAC

### 9.1. Thiết lập Custom Policy (Priority 1)
1. Tại tab **🌐 Giám Sát Website**, bấm **"⚙️ Chính sách"** trên thẻ **DVWA**.
2. Thêm chính sách mới: Loại `PATH_RESTRICT` (hoặc `IP_BLOCK`), giá trị `/vulnerabilities/upload/`, hành động `BLOCK`, lý do *"Khóa tạm chức năng Upload"*.
3. Khi ở chế độ `ENFORCE`, truy cập đường dẫn trên sẽ bị chặn ngay `403` với Risk Score `100.0` trước khi cần chạy bộ luật hay ML.

### 9.2. Phân quyền RBAC 2 vai trò (`ADMIN` vs `ANALYST`)
1. **Quyền `ADMIN`**: Bấm **"👥 Quản lý Người dùng"** để xem danh sách, tạo tài khoản mới (Bcrypt 10 rounds), đổi vai trò `ADMIN ↔ ANALYST` hoặc Khóa/Kích hoạt. Thử khóa hoặc hạ quyền tài khoản `ADMIN` cuối cùng $\rightarrow$ hệ thống từ chối để bảo vệ an toàn.
2. **Quyền `ANALYST` (Read-Only)**: Đăng xuất `admin`, đăng nhập `analyst`:
   - Nút **"👥 Quản lý Người dùng"**, nút bật **`🛡️ ENFORCE`**, nút tạo/xóa chính sách và đăng ký website **đều bị ẩn** (gọi API trực tiếp cũng bị Backend trả **`403 Forbidden`**).
   - `ANALYST` vẫn xem đầy đủ Dashboard, Alerts, Logs, Evidence, nopCommerce Sessions và chạy Health Check (`/verify`).

---

## 10. KỊCH BẢN 7: PHÒNG THỦ THÍCH ỨNG, CHUỖI CHỨNG CỨ & BENCHMARK / ABLATION V2

1. Mở tab **🛡️ Phòng Thủ Thích Ứng** (`AdaptiveDefenseSection`):
   - Quan sát 4 thẻ tổng quan (*Hồ Sơ Chứng Cứ*, *Chặn Tích Cực BLOCK*, *Giám Sát MONITOR*, *Điểm Rủi Ro TB*).
   - Lọc theo quyết định (`BLOCK` / `MONITOR` / `ALLOW`) hoặc dán `X-Request-Id` để truy vết nhanh.
   - Bấm **"Chi tiết"** trên từng dòng để xem `decisionReason`, `processingTimeMs`, `matchedFeatures` và khối JSON **Structured Evidence**.
2. Bấm **"📊 Xem Kết Quả Benchmark Thực Nghiệm"** để trình bày Modal 4 tab (So sánh 3 phương pháp, Ma trận nhầm lẫn, Nghiên cứu triệt tiêu Ablation, Theo nhóm tấn công).
3. **Tái lập Benchmark Ablation v2 (Chống rò rỉ dữ liệu — 1.573 Benign + 365 Attack)**:
   ```powershell
   python scripts/benchmark/run-benchmark.py --output reports/benchmark/adaptive-ablation-v2.json
   ```
   - Kết quả ghi nhận trong [docs/advanced-defense/benchmark-v2.md](./docs/advanced-defense/benchmark-v2.md): Average Precision điểm rủi ro tăng từ **`90.88%`** (Luật + chuẩn hóa) lên **`96.63%`** (+Isolation Forest), Recall ngưỡng hiệu chỉnh validation tăng từ **`64.93%` (237/365)** lên **`67.67%` (247/365)**, với **`0/1.573`** cảnh báo nhầm và **`0/1.573`** chặn nhầm.

---

## 11. BỘ LỆNH BẮN TEST NHANH BẰNG POWERSHELL / CURL (DỰ PHÒNG)

```powershell
# 1. Request sạch (luôn trả 200/302 kể cả khi ENFORCE)
curl.exe -i "http://localhost:8080/site/dvwa/"

# 2. SQL Injection
curl.exe -i "http://localhost:8080/site/dvwa/vulnerabilities/sqli/?id=1'+OR+'1'='1&Submit=Submit"

# 3. Anti-Evasion SQLi (Double URL Encoding + SQL Comment)
curl.exe -i "http://localhost:8080/site/dvwa/vulnerabilities/sqli/?id=1%2527%20UN/**/ION%20SEL/**/ECT%20null,version()--&Submit=Submit"

# 4. Reflected XSS
curl.exe -i "http://localhost:8080/site/dvwa/vulnerabilities/xss_r/?name=%3Cscript%3Ealert(1)%3C/script%3E"

# 5. Path Traversal
curl.exe -i "http://localhost:8080/site/dvwa/vulnerabilities/fi/?page=../../../../etc/passwd"

# 6. Command Injection
curl.exe -i "http://localhost:8080/site/dvwa/vulnerabilities/exec/?ip=127.0.0.1;whoami"

# 7. Security Scanner (sqlmap) & Suspicious URL Probe (/.env)
curl.exe -i -A "sqlmap/1.7" "http://localhost:8080/site/owasp_juice_shop/"
curl.exe -i "http://localhost:8080/site/owasp_juice_shop/.env"
```

---

## 12. BỘ CÂU HỎI PHẢN BIỆN THƯỜNG GẶP & GỢI Ý TRẢ LỜI (Q&A)

| Câu hỏi thường gặp | Gợi ý trả lời ngắn gọn & chính xác *(xem chi tiết tại `THEORY_OF_OPERATION.md`)* |
|---|---|
| **1. ML báo sai thì có chặn nhầm người dùng thật không?** | **Không.** `adaptiveScorer.js` giới hạn trần điểm ML đơn lẻ ở `48.0`, luôn thấp hơn ngưỡng `BLOCK_THRESHOLD = 70.0`. ML đơn lẻ chỉ tạo `MONITOR` để điều tra, không bao giờ tự chặn `403` (Ablation v2: `0/1.573` chặn nhầm). |
| **2. Vai trò thực sự của Isolation Forest trong Ablation v2 là gì?** | Ở cấu hình hiện hành, Isolation Forest **cải thiện xếp hạng rủi ro** (Average Precision tăng từ `90.88%` lên `96.63%`) giúp chuyên viên SOC ưu tiên xử lý cảnh báo chính xác hơn, và khi hiệu chỉnh ngưỡng trên validation (FPR budget 1%) giúp tăng thêm 10 cảnh báo đúng (`64.93% → 67.67%`). |
| **3. Làm sao phát hiện bot chỉ gửi `GET 200` không có SQLi/XSS?** | Dùng lớp **Session Context Modeling (`catalogSequence.js`)** trên nopCommerce theo dõi chuỗi tìm kiếm và quay lại cùng sản phẩm trong cửa sổ `45 giây` (chế độ `progress`, `timed`, `sequence`, `count`) kèm mã hóa HMAC theo phiên. |
| **4. Kẻ tấn công mã hóa payload (`%2527`, `UN/**/ION`) thì sao?** | Mọi request đi qua `requestNormalizer.js`: giải mã URL đệ quy 3 vòng, giải mã HTML entities, gộp từ khóa SQL bị chẻ bằng comment `/**/` và xóa Null Byte trước khi so khớp luật. |
| **5. Nếu Detection Engine hoặc PostgreSQL sập thì website có sập không?** | **Không.** Gateway áp dụng **Fail-Open** sau 1s timeout; nếu Python Engine tắt, `policyEngine.js` chạy 5 bộ luật dự phòng nội tuyến; nếu DB tắt, Web App ghi dự phòng xuống file log cục bộ (`Degraded File Mode`). |

---

## 13. DỪNG HỆ THỐNG & KHẮC PHỤC SỰ CỐ THƯỜNG GẶP (TROUBLESHOOTING)

### Lệnh dừng hệ thống
- **Docker Compose**: `docker compose down` *(giữ nguyên volume dữ liệu PostgreSQL và Caddy CA)*.
- **Native Windows**: `.\scripts\stop\stop-all.bat`.

### Xử lý sự cố thường gặp

| Hiện tượng | Nguyên nhân | Cách khắc phục |
|---|---|---|
| **Trình duyệt báo chứng chỉ HTTPS không tin cậy (`https://localhost/`)** | Chưa cài CA công khai của Caddy vào kho Root | Chạy 2 lệnh `docker compose cp edge:...` và `Import-Certificate` trong [docs/setup/docker-https.md](./docs/setup/docker-https.md) |
| **Lỗi "Không thể kết nối đến máy chủ xác thực"** | Backend Node.js (`:3000`) chưa bật hoặc container chưa healthy | Kiểm tra `docker compose ps` hoặc chạy lại `.\scripts\start\start-all.bat` |
| **Lỗi `502 Bad Gateway`** khi mở `/site/dvwa/` | Container mục tiêu đang dừng | Chạy `docker start dvwa-db-1 dvwa-dvwa-1 juice-shop-lab` |
| **Gửi tấn công nhưng Dashboard không nhảy số** | Truy cập trực tiếp cổng container thay vì qua Gateway | Luôn truy cập qua Gateway (`https://gateway.localhost` hoặc `http://localhost:8080/site/...`) |
| **Lỗi `429 Too Many Requests` khi đăng nhập Dashboard** | Nhập sai mật khẩu 5 lần liên tiếp | Đợi 5 phút hoặc khởi động lại dịch vụ `web-app` |

---
**SECURITY GUARD © 2026 — Đồ án môn Bảo mật và An toàn Hệ thống Thông tin (BM&ATTT)**
