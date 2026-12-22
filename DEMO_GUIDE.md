# HƯỚNG DẪN THỰC NGHIỆM VÀ DEMO TOÀN DIỆN
## SECURITY GUARD — Giám sát và phát hiện hành vi bất thường trên website qua nhật ký truy cập

> **Trọng tâm 4 nhóm**: **Brute Force**, **SQL Injection (SQLi)**, **Cross-Site Scripting (XSS)** và **Request HTTP bất thường**.  
> **Môi trường Docker Labs**: **DVWA** và **OWASP Juice Shop**.  
> Tài liệu đi kèm: [Lý thuyết Hoạt động (THEORY_OF_OPERATION.md)](./THEORY_OF_OPERATION.md) | [Docker HTTPS](./docs/setup/docker-https.md) | [Demo Kali 403](./docs/setup/kali-enforce.md) | [Ablation v2](./docs/advanced-defense/benchmark-v2.md)

---

## 📌 MỤC LỤC
1. [Demo Nhanh 4 Nhóm Từ Nhật Ký Truy Cập (Docker Compose — Khuyến Nghị)](#1-demo-nhanh-4-nhóm-từ-nhật-ký-truy-cập-docker-compose--khuyến-nghị)
2. [Thông Số Kiến Trúc, Cổng Dịch Vụ & 2 Chế Độ Khởi Chạy](#2-thông-số-kiến-trúc-cổng-dịch-vụ--2-chế-độ-khởi-chạy)
3. [Lộ Trình Thuyết Trình Đề Xuất (10–15 Phút)](#3-lộ-trình-thuyết-trình-đề-xuất-1015-phút)
4. [Kịch Bản 1: Giám Sát Đa Website (DVWA & Juice Shop) & Health Check](#4-kịch-bản-1-giám-sát-đa-website-dvwa--juice-shop--health-check)
5. [Kịch Bản 2: Phát Hiện 4 Nhóm Tấn Công Thời Gian Thực (+ Chống Né Tránh)](#5-kịch-bản-2-phát-hiện-4-nhóm-tấn-công-thời-gian-thực--chống-né-tránh)
6. [Kịch Bản 3: Xem Bằng Chứng, Machine Learning & Quy Trình Xử Lý SOC](#6-kịch-bản-3-xem-bằng-chứng-machine-learning--quy-trình-xử-lý-soc)
7. [Kịch Bản 4: Phòng Thủ Chủ Động (ENFORCE Mode — Chặn 403 & Demo Kali DVWA/Juice Shop)](#7-kịch-bản-4-phòng-thủ-chủ-động-enforce-mode--chặn-403--demo-kali-dvwajuice-shop)
8. [Kịch Bản 5: Chính Sách Chặn Quản Trị (Policy Engine) & Phân Quyền RBAC](#8-kịch-bản-5-chính-sách-chặn-quản-trị-policy-engine--phân-quyền-rbac)
9. [Kịch Bản 6: Phòng Thủ Thích Ứng, Chuỗi Chứng Cứ & Benchmark / Ablation v2](#9-kịch-bản-6-phòng-thủ-thích-ứng-chuỗi-chứng-cứ--benchmark--ablation-v2)
10. [Bộ Lệnh Bắn Test Nhanh Bằng PowerShell / cURL (Dự Phòng)](#10-bộ-lệnh-bắn-test-nhanh-bằng-powershell--curl-dự-phòng)
11. [Bộ Câu Hỏi Phản Biện Thường Gặp & Gợi Ý Trả Lời (Q&A)](#11-bộ-câu-hỏi-phản-biện-thường-gặp--gợi-ý-trả-lời-qa)
12. [Dừng Hệ Thống & Khắc Phục Sự Cố Thường Gặp (Troubleshooting)](#12-dừng-hệ-thống--khắc-phục-sự-cố-thường-gặp-troubleshooting)

---

## 1. DEMO NHANH 4 NHÓM TỪ NHẬT KÝ TRUY CẬP (DOCKER COMPOSE — KHUYẾN NGHỊ)

```powershell
Set-Location -LiteralPath 'D:\BM&ATTT\security-guard'
docker compose exec -T web-app node src/scripts/demo-access-logs.js brute
docker compose exec -T web-app node src/scripts/demo-access-logs.js sql
docker compose exec -T web-app node src/scripts/demo-access-logs.js xss
docker compose exec -T web-app node src/scripts/demo-access-logs.js traffic
```

| Ca | Đối chứng và dấu hiệu | Kết quả mong đợi |
|---|---|---|
| `brute` | 1 lần đăng nhập thành công rồi 5 bản ghi `POST /login` trả `401` từ cùng IP trong 300s | Bản ghi 401 thứ 5 kích hoạt `RULE-BF-001`, 70 điểm (`HIGH`) |
| `sql` | Tìm kiếm bình thường rồi 1 URL chứa chỉ dấu lược đồ SQL | `RULE-SQLI-001`, 80 điểm (mức tổng hợp `CRITICAL`) |
| `xss` | Tìm kiếm bình thường rồi 1 URL chứa dấu đóng thẻ script mã hóa | `RULE-XSS-001`, 75 điểm (`HIGH`) |
| `traffic` | 101 bản ghi `GET` cùng IP trong 20s | Bản ghi thứ 101 kích hoạt `RULE-TRAFFIC-001`, 40 điểm (`MEDIUM`) |

Đăng nhập [Dashboard HTTPS](https://localhost/), chọn website **Research · Synthetic access logs** trong **Quản Lý Cảnh Báo An Ninh** và đối chiếu `Request ID`, `HTTP status`, luật, điểm và lý do.

---

## 2. THÔNG SỐ KIẾN TRÚC, CỔNG DỊCH VỤ & 2 CHẾ ĐỘ KHỞI CHẠY

### Chế độ A — Docker Compose + Caddy HTTPS (`443/tcp`)
```powershell
Set-Location -LiteralPath 'D:\BM&ATTT\security-guard'
node scripts/setup/prepare-docker.cjs
docker compose up -d --build --wait
docker compose ps
```
- **Dashboard & API/SSE**: `https://localhost/` | **Gateway Health**: `https://gateway.localhost/health`
- **Kali Labs (kèm `-f docker-compose.enforce.yml`)**: `https://dvwa.test/`, `https://juice.test/`

### Chế độ B — Windows Native (HTTP Localhost)
```powershell
Set-Location -LiteralPath 'D:\BM&ATTT\security-guard'
.\scripts\start\start-all.bat
```

| Thành phần | Địa chỉ truy cập | Công nghệ & Tài khoản |
|---|---|---|
| **Dashboard Quản Trị** | `http://localhost:5173` | React 18 + Vite 5 (`admin`/`Admin@123456`, `analyst`/`Analyst@123456`) |
| **Monitoring Gateway** | `http://localhost:8080` | Node.js Reverse Proxy |
| **Web App Backend API** | `http://localhost:3000` | Node.js Express + PostgreSQL + SSE |
| **Detection & ML Engine** | `http://localhost:5000/docs` | Python 3 + FastAPI / Uvicorn + Isolation Forest v1.0.0 |
| **OWASP Juice Shop** | `http://localhost:8080/site/owasp_juice_shop/` | Docker Container (`:4101`) — Node.js / Angular SPA |
| **DVWA** | `http://localhost:8080/site/dvwa/login.php` | Docker Container (`:4102`) — PHP/MySQL (`admin` / `password`) |

---

## 3. LỘ TRÌNH THUYẾT TRÌNH ĐỀ XUẤT (10–15 PHÚT)

| Thời lượng | Nội dung trình diễn | Điểm nhấn |
|---|---|---|
| **0:00 – 2:30** | **Demo 4 nhóm từ Access Logs (Mục 1)** | Chạy `demo-access-logs.js` (`brute`, `sql`, `xss`, `traffic`) và đối chiếu Request ID trên Dashboard. |
| **2:30 – 6:00** | **Phát hiện thực tế trên DVWA & Juice Shop + Anti-Evasion (Mục 5)** | Bắn SQLi, XSS, Scanner/Suspicious URL và payload Double URL Encoding (`%2527` + `UN/**/ION`); Toast SSE nhảy tức thì. |
| **6:00 – 9:30** | **Phòng thủ chủ động `ENFORCE` 403 & DVWA Brute Force High (Mục 7)** | Chặn `403` ngay tại Gateway trên DVWA & Juice Shop; demo DVWA High Brute Force (lượt 5 `MONITOR`, lượt 6 `BLOCK 403` kèm `trigger_request_id`). |
| **9:30 – 12:00** | **SOC Lifecycle, Custom Policy & RBAC (Mục 6 & 8)** | Vòng đời `NEW → ACK → RESOLVED`; so sánh `ADMIN` vs `ANALYST` (Read-Only). |
| **12:00 – 15:00** | **Chuỗi chứng cứ & Benchmark Ablation v2 (Mục 9)** | Xem JSON Structured Evidence và kết quả Ablation v2 (Average Precision `90.88% → 96.63%`, `0/1.573` cảnh báo & chặn nhầm). |

---

## 4. KỊCH BẢN 1: GIÁM SÁT ĐA WEBSITE (DVWA & JUICE SHOP) & HEALTH CHECK

1. Đăng nhập Dashboard bằng `admin`, kiểm tra 5 đèn **System Status** đều **Online** và nhãn **`Live SSE Stream`**.
2. Vào tab **🌐 Giám Sát Website**, quan sát 2 thẻ Docker Labs: **OWASP Juice Shop** (`:4101`) và **DVWA** (`:4102`).
3. Bấm **"🩺 Kiểm tra kết nối"** trên thẻ **DVWA** $\rightarrow$ xác nhận **`● HEALTHY`**, sau đó bấm **"🚀 Mở qua Gateway"**.

---

## 5. KỊCH BẢN 2: PHÁT HIỆN 4 NHÓM TẤN CÔNG THỜI GIAN THỰC (+ CHỐNG NÉ TRÁNH)

Đảm bảo **DVWA** đang ở `👁️ MONITOR_ONLY`. Đăng nhập DVWA (`admin` / `password`), chọn **DVWA Security → Low → Submit**.

1. **SQL Injection (`RULE-SQLI-001`, 80 điểm, `CRITICAL`)**: Vào *SQL Injection*, nhập `1' OR '1'='1` hoặc `1' UNION SELECT null, user() #`.
2. **XSS Reflected (`RULE-XSS-001`, 75 điểm, `HIGH`)**: Vào *XSS (Reflected)*, nhập `<script>alert('Security-Guard-XSS')</script>`.
3. **Brute Force (`RULE-BF-001`, 70 điểm, `HIGH`)**: Dùng kịch bản DVWA High (Mục 7.2) hoặc `demo-access-logs.js brute` (Mục 1).
4. **Request HTTP bất thường (`RULE-SCAN-001`, `RULE-URL-001`, `RULE-TRAFFIC-001` + ML)**: Gửi request với User-Agent `sqlmap/1.7` hoặc truy cập `/.env` trên Juice Shop, hoặc bắn >100 req/60s.
5. **Chống Né Tránh Đa Tầng (Anti-Evasion)**:
   ```text
   http://localhost:8080/site/dvwa/vulnerabilities/sqli/?id=1%2527%20UN/**/ION%20SEL/**/ECT%20null,version()--&Submit=Submit
   ```
   `requestNormalizer.js` giải mã 2 vòng URL và gộp `UN/**/ION` $\rightarrow$ vẫn bắt chính xác `SQL_INJECTION`.

---

## 6. KỊCH BẢN 3: XEM BẰNG CHỨNG, MACHINE LEARNING & QUY TRÌNH XỬ LÝ SOC

1. Bấm **"Chi tiết"** trên một cảnh báo $\rightarrow$ xem Rule ID, Detection Reason, Isolation Forest Score (ngưỡng `-0.0256`) và HTTP Request Log liên kết.
2. Trình diễn quy trình xử lý SOC (`ADMIN`): `NEW` $\rightarrow$ `ACKNOWLEDGED` $\rightarrow$ `RESOLVED` $\rightarrow$ `Reopen` và bộ lọc theo Website / Mức độ / Trạng thái.

---

## 7. KỊCH BẢN 4: PHÒNG THỦ CHỦ ĐỘNG (ENFORCE MODE — CHẶN 403 & DEMO KALI DVWA/JUICE SHOP)

### 7.1. Bật `ENFORCE` trên Dashboard
1. Trên thẻ **DVWA**, bấm **`🛡️ ENFORCE`**.
2. Gửi request sạch (VD: User ID `1`) $\rightarrow$ đi qua bình thường (`HTTP 200`).
3. Gửi lại `1' OR '1'='1` $\rightarrow$ Gateway chặn ngay **`403 Forbidden`** (`X-Security-Guard-Enforced: BLOCK`) trước khi chạm container DVWA; đối chiếu trong **Enforcement Audit Logs**.

### 7.2. Demo Kali VMnet1 & DVWA Brute Force mức High ([docs/setup/kali-enforce.md](./docs/setup/kali-enforce.md))
```powershell
$env:KALI_LAB_IP = (Get-NetIPAddress -InterfaceAlias 'VMware Network Adapter VMnet1' -AddressFamily IPv4).IPAddress
$compose = @('-f','docker-compose.yml','-f','docker-compose.enforce.yml')
docker compose @compose up -d --build
docker compose @compose cp lab-edge:/data/caddy/pki/authorities/local/root.crt ./config/secrets/enforce-lab-ca.crt
```
- Từ Kali, mở `https://dvwa.test/` hoặc `https://juice.test/`.
- **DVWA Brute Force High**: Chọn **DVWA Security → High**, mở **Brute Force**, gửi sai 5 lần trong 300s $\rightarrow$ lần thứ 5 gắn `X-Security-Guard-Alert: RULE-BF-001` (`MONITOR`), từ lần thứ 6 trở đi Gateway chặn **`403 Forbidden`** (`BLOCK`) trong 5 phút, trả cả `request_id` và `trigger_request_id` để dán vào tab **Phòng Thủ Thích Ứng** đối chiếu.

---

## 8. KỊCH BẢN 5: CHÍNH SÁCH CHẶN QUẢN TRỊ (POLICY ENGINE) & PHÂN QUYỀN RBAC

1. **Custom Policy (Priority 1)**: Bấm **"⚙️ Chính sách"** trên thẻ DVWA $\rightarrow$ tạo `PATH_RESTRICT` hoặc `IP_BLOCK` với hành động `BLOCK` $\rightarrow$ có hiệu lực chặn ngay `403` (Risk `100.0`) ở chế độ `ENFORCE`.
2. **RBAC 2 vai trò (`ADMIN` vs `ANALYST`)**: Đăng nhập `admin` mở **👥 Quản lý Người dùng** (tạo user, đổi role, kiểm tra khóa Admin cuối cùng bị từ chối). Sau đó đăng nhập `analyst` $\rightarrow$ xác nhận nút quản trị và chuyển `ENFORCE` bị ẩn, API sửa đổi trả `403`.

---

## 9. KỊCH BẢN 6: PHÒNG THỦ THÍCH ỨNG, CHUỖI CHỨNG CỨ & BENCHMARK / ABLATION V2

1. Vào tab **🛡️ Phòng Thủ Thích Ứng**, lọc `BLOCK`/`MONITOR`/`ALLOW` hoặc dán `X-Request-Id`, bấm **"Chi tiết"** để xem chuỗi chứng cứ JSON.
2. Bấm **"📊 Xem Kết Quả Benchmark Thực Nghiệm"** xem Modal 4 tab.
3. Tái lập Ablation v2: `python scripts/benchmark/run-benchmark.py --output reports/benchmark/adaptive-ablation-v2.json` (Average Precision `90.88% → 96.63%`, `0/1.573` cảnh báo nhầm & chặn nhầm).

---

## 10. BỘ LỆNH BẮN TEST NHANH BẰNG POWERSHELL / CURL (DỰ PHÒNG)

```powershell
# 1. Request sạch
curl.exe -i "http://localhost:8080/site/dvwa/"

# 2. SQL Injection & Anti-Evasion SQLi
curl.exe -i "http://localhost:8080/site/dvwa/vulnerabilities/sqli/?id=1'+OR+'1'='1&Submit=Submit"
curl.exe -i "http://localhost:8080/site/dvwa/vulnerabilities/sqli/?id=1%2527%20UN/**/ION%20SEL/**/ECT%20null,version()--&Submit=Submit"

# 3. Reflected XSS
curl.exe -i "http://localhost:8080/site/dvwa/vulnerabilities/xss_r/?name=%3Cscript%3Ealert(1)%3C/script%3E"

# 4. Request HTTP bất thường (Scanner & Suspicious URL)
curl.exe -i -A "sqlmap/1.7" "http://localhost:8080/site/owasp_juice_shop/"
curl.exe -i "http://localhost:8080/site/owasp_juice_shop/.env"
```

---

## 11. BỘ CÂU HỎI PHẢN BIỆN THƯỜNG GẶP & GỢI Ý TRẢ LỜI (Q&A)

| Câu hỏi thường gặp | Gợi ý trả lời ngắn gọn & chính xác |
|---|---|
| **1. ML báo sai thì có chặn nhầm người dùng thật không?** | **Không.** `adaptiveScorer.js` giới hạn trần ML đơn lẻ ở `48.0 < 70.0` (`BLOCK_THRESHOLD`), nên ML đơn lẻ chỉ tạo `MONITOR`, không bao giờ tự chặn `403`. |
| **2. Vì sao DVWA Brute Force mức High cần hook header nội bộ?** | Vì form Brute Force của DVWA gửi `GET` và luôn trả `HTTP 200` dù sai mật khẩu. Hook PHP gắn `X-SG-DVWA-High-Auth: failure` chỉ ở nhánh sai mật khẩu; Gateway đọc rồi xóa ngay trước khi trả client, đồng thời cắt query string để bảo vệ mật khẩu. |
| **3. Kẻ tấn công mã hóa payload (`%2527`, `UN/**/ION`) thì sao?** | `requestNormalizer.js` giải mã URL đệ quy 3 vòng, giải mã HTML entities, gộp từ khóa SQL bị chẻ bằng comment và xóa Null Byte trước khi so khớp luật. |
| **4. Detection Engine hoặc PostgreSQL sập thì website có sập không?** | **Không.** Gateway Fail-Open sau 1s; `policyEngine.js` có luật dự phòng nội tuyến; Web App tự chuyển File Fallback Mode khi DB offline. |

---

## 12. DỪNG HỆ THỐNG & KHẮC PHỤC SỰ CỐ THƯỜNG GẶP (TROUBLESHOOTING)

- **Docker Compose**: `docker compose down` | **Native Windows**: `.\scripts\stop\stop-all.bat`.
- **Lỗi `502 Bad Gateway`**: Kiểm tra container DVWA/Juice Shop (`docker start dvwa-db-1 dvwa-dvwa-1 juice-shop-lab`).
- **Dashboard không nhảy số**: Đảm bảo truy cập qua Gateway (`https://gateway.localhost` hoặc `http://localhost:8080/site/...`), không truy cập thẳng cổng `:4101` / `:4102`.

---
**SECURITY GUARD © 2026 — Đồ án môn Bảo mật và An toàn Hệ thống Thông tin (BM&ATTT)**
