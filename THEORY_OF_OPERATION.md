# LÝ THUYẾT HOẠT ĐỘNG & KIẾN TRÚC KỸ THUẬT HỆ THỐNG
## DỰ ÁN: SECURITY GUARD — HỆ THỐNG GIÁM SÁT, PHÁT HIỆN HÀNH VI BẤT THƯỜNG TRÊN WEBSITE QUA NHẬT KÝ TRUY CẬP

> **Tài liệu kỹ thuật chuyên sâu (Theory of Operation)**  
> Trọng tâm nghiên cứu: **Brute Force**, **SQL Injection (SQLi)**, **Cross-Site Scripting (XSS)** và **Request HTTP bất thường**.  
> Môi trường thực nghiệm Docker Labs: **DVWA** và **OWASP Juice Shop**.  
> Tài liệu đi kèm: [Hướng dẫn Demo & Thực nghiệm (DEMO_GUIDE.md)](./DEMO_GUIDE.md) | [Triển khai Docker HTTPS](./docs/setup/docker-https.md) | [Demo Kali Enforce](./docs/setup/kali-enforce.md) | [Ablation v2](./docs/advanced-defense/benchmark-v2.md)

---

## 📌 MỤC LỤC
1. [Đặt vấn đề, Phạm vi 4 Nhóm & Cơ sở Khoa học](#1-đặt-vấn-đề-phạm-vi-4-nhóm--cơ-sở-khoa-học)
2. [Kiến trúc Tổng thể Microservices & Triển khai Docker HTTPS](#2-kiến-trúc-tổng-thể-microservices--triển-khai-docker-https)
3. [Lý thuyết 3 Mô hình Tích hợp Website & Monitoring Gateway](#3-lý-thuyết-3-mô-hình-tích-hợp-website--monitoring-gateway)
4. [Tầng Chuẩn hóa & Giải mã Chống Né tránh (Request Normalizer)](#4-tầng-chuẩn-hóa--giải-mã-chống-né-tránh-request-normalizer)
5. [Động cơ Phát hiện Luật Chữ ký & Cửa sổ Trượt (6 Detectors)](#5-động-cơ-phát-hiện-luật-chữ-ký--cửa-sổ-trượt-6-detectors)
6. [Động cơ Học máy Phát hiện Bất thường (Isolation Forest ML)](#6-động-cơ-học-máy-phát-hiện-bất-thường-isolation-forest-ml)
7. [Cơ chế Hợp lực Thích ứng, Ma trận Quyết định & Brute Force DVWA High](#7-cơ-chế-hợp-lực-thích-ứng-ma-trận-quyết-định--brute-force-dvwa-high)
8. [Kiến trúc Bảo mật Nội tại, Xác thực & Phân quyền (Auth, RBAC & Hardening)](#8-kiến-trúc-bảo-mật-nội-tại-xác-thực--phân-quyền-auth-rbac--hardening)
9. [Giám sát Thời gian thực (SSE), Lưu trữ Kép & Cấu trúc PostgreSQL](#9-giám-sát-thời-gian-thực-sse-lưu-trữ-kép--cấu-trúc-postgresql)
10. [Đánh giá Thực nghiệm, Ablation v2 & Giới hạn Phương pháp](#10-đánh-giá-thực-nghiệm-ablation-v2--giới-hạn-phương-pháp)

---

## 1. ĐẶT VẤN ĐỀ, PHẠM VI 4 NHÓM & CƠ SỞ KHOA HỌC

**SECURITY GUARD** tập trung phân tích nhật ký truy cập HTTP để trả lời 3 câu hỏi cốt lõi: *Website đang ghi nhận hành vi gì? Dấu hiệu nào kích hoạt cảnh báo/chặn? Và những request nào là bằng chứng truy vết (`X-Request-Id`)?*

### 1.1. Bốn nhóm hành vi bất thường trọng tâm

| Nhóm hành vi | Dấu hiệu cốt lõi trong nhật ký truy cập | Bộ dò tương ứng |
|---|---|---|
| **1. Brute Force (Dò mật khẩu)** | Nhiều lần đăng nhập thất bại (`HTTP 401` vào `/login` hoặc tín hiệu thất bại xác thực từ origin DVWA High) từ cùng 1 IP trong cửa sổ `300 giây`. | `RULE-BF-001` (`brute_force.py`, `dvwaFailures.js`) |
| **2. SQL Injection (SQLi)** | Mẫu cú pháp SQL đáng ngờ (`UNION SELECT`, `' OR 1=1`, `information_schema.`, `SLEEP(`,...) trong URL/tham số sau khi giải mã chống né tránh. | `RULE-SQLI-001` (`sql_injection.py`) |
| **3. Cross-Site Scripting (XSS)** | Dấu hiệu chèn mã kịch bản (`<script>`, `</script>`, `onerror=`, `javascript:`, `<svg`,...) trong dữ liệu yêu cầu. | `RULE-XSS-001` (`xss.py`) |
| **4. Request HTTP bất thường** | Tần suất truy cập tăng đột biến (`> 100 req / 60s`), công cụ quét tự động (`sqlmap`, `nikto`, `nmap`), dò tệp nhạy cảm (`/.env`, `/.git`), và sai lệch thống kê đa chiều trên vector 11 đặc trưng HTTP. | `RULE-TRAFFIC-001`, `RULE-SCAN-001`, `RULE-URL-001` + **Isolation Forest ML** |

### 1.2. Giải pháp Adaptive Hybrid Defense
- **Luật chữ ký thuần túy**: Chính xác cao, độ trễ ~0.04 ms nhưng dễ bị qua mặt bởi mã hóa lồng (`%2527`, `UN/**/ION`) hoặc hành vi ngoại lai chưa có luật.
- **Học máy thuần túy**: Phát hiện sai lệch thống kê không cần nhãn tấn công nhưng có nguy cơ báo động giả trên URL hợp lệ phức tạp.
- **Security Guard (Lai thích ứng)**: Kết hợp **Chuẩn hóa đa tầng + 6 Bộ dò luật + Isolation Forest (11 đặc trưng) + Giới hạn trần an toàn cho ML đơn lẻ (`48.0 < 70.0`)**, giúp nâng độ chính xác xếp hạng rủi ro (Average Precision tăng từ `90.88%` lên `96.63%`) mà vẫn duy trì **0% chặn nhầm**.

---

## 2. KIẾN TRÚC TỔNG THỂ MICROSERVICES & TRIỂN KHAI DOCKER HTTPS

```mermaid
flowchart TB
    Client["👤 Trình duyệt Quản trị / Client<br/>(https://localhost)"]
    Kali["🐉 Máy kiểm thử Kali Linux (VMnet1)<br/>(https://dvwa.test, https://juice.test)"]

    subgraph EdgeTLS["1. Tầng Biên TLS (Caddy Reverse Proxy — TCP 443)"]
        CADDY["🔒 Caddy Edge (127.0.0.1:443)<br/>• https://localhost → Dashboard + API + SSE<br/>• https://gateway.localhost → Gateway"]
        LAB_CADDY["🔒 Lab Caddy (VMnet1:443)<br/>• dvwa.test / juice.test"]
    end

    subgraph Proxy["2. Tầng Kiểm soát Biên (Monitoring Gateway :8080)"]
        GW["🛡️ Monitoring Gateway (Node.js)<br/>• Path / Host / Cookie / Referer Routing<br/>• SSRF Validator & Payload Limit (1MB)<br/>• DVWA High Failure Tracker (dvwaFailures.js)<br/>• Redirect & Set-Cookie Sanitization"]
    end

    subgraph Targets["3. Hai Môi trường Docker Labs Mục tiêu"]
        DVWA["🧪 DVWA (:4102)<br/>PHP / Apache / MySQL"]
        JUICE["🧪 OWASP Juice Shop (:4101)<br/>Node.js / Angular SPA / SQLite"]
    end

    subgraph Core["4. Tầng Điều phối & Chính sách (Web App :3000)"]
        API["Express Core API & RBAC"]
        NORM["Request Normalizer<br/>(URL x3, HTML, SQL Comment, Redact)"]
        PE["Policy Engine & Adaptive Scorer<br/>(Priority 1 → 2 → 3 + Fallback Rules)"]
        SSE["AlertStream (SSE)"]
    end

    subgraph AI["5. Tầng Phân tích & Học máy (Detection Engine :5000)"]
        RE["Rule Engine (6 Detectors + RiskScorer)"]
        ML["Isolation Forest ML (11 Features, v1.0.0)"]
    end

    subgraph Storage["6. Tầng Lưu trữ & Giao diện"]
        DB[("PostgreSQL (:5432)<br/>8 Core Tables")]
        DASH["📊 React 18 + Vite Dashboard<br/>Alerts | Websites | Adaptive Defense | RBAC"]
    end

    Client <-->|"HTTPS 443"| CADDY
    Kali <-->|"HTTPS 443 (VMnet1)"| LAB_CADDY
    CADDY --> DASH
    CADDY --> API
    CADDY --> GW
    LAB_CADDY --> GW
    GW -->|"POST /api/monitoring/decision"| PE
    PE --> NORM -->|"POST /analyze"| RE
    RE <--> ML
    PE -->|"ALLOW / BLOCK (403)"| GW
    GW --> DVWA
    GW --> JUICE
    GW -.->|"Async Telemetry /api/ingest/events"| API
    API --> DB
    PE --> DB
    API --> SSE --> DASH
```

---

## 3. LÝ THUYẾT 3 MÔ HÌNH TÍCH HỢP WEBSITE & MONITORING GATEWAY

| Mô hình tích hợp | Cơ chế hoạt động | Hỗ trợ chặn 403 (`ENFORCE`) |
|---|---|:---:|
| **`REVERSE_PROXY`** | Lưu lượng đi qua Gateway `:8080` (hoặc Caddy HTTPS) trước khi tới DVWA / Juice Shop. | ✅ Có |
| **`APPLICATION_AGENT`** | Middleware `agents/node-agent` ký `HMAC-SHA256` (`X-Agent-Signature`), hàng đợi tối đa 500, ẩn danh credential tại nguồn. | ❌ Chỉ giám sát |
| **`LOG_INGESTION`** | Đẩy nhật ký truy cập vào `POST /api/ingest/logs` qua `logParser.js` (VD: `demo-access-logs.js`). | ❌ Chỉ giám sát |

**Kỹ thuật Reverse Proxy trong `gateway/server.js`**: Định tuyến 4 lớp (`X-Website-Id` → `/site/:website_id/*` → `Host` → Cookie `secguard_site`/Referer cho Angular SPA của Juice Shop), viết lại `Location` cho redirect, gỡ `domain=` & hạ `SameSite=Lax` cho `Set-Cookie`, kiểm tra SSRF (`ssrfValidator.js`), và Fail-Open sau `1000 ms` timeout.

---

## 4. TẦNG CHUẨN HÓA & GIẢI MÃ CHỐNG NÉ TRÁNH (REQUEST NORMALIZER)

Mọi URL và tham số truy vấn đi qua 4 bước trong `web-app/src/services/requestNormalizer.js`:
1. **Giải mã URL đệ quy (`recursiveUrlDecode`, tối đa 3 vòng)**: `%2527%2520OR%25201%253D1` → `%27%20OR%201%3D1` → `' OR 1=1`.
2. **Giải mã thực thể HTML (`decodeHtmlEntities`)**: `&lt;`, `&gt;`, `&#39;`, `&#x27;`,... → `<`, `>`, `'`.
3. **Chuẩn hóa cú pháp SQL bị chèn comment (`normalizeSqlSyntax`)**: `UN/**/ION` → `UNION`, `SEL/**/ECT` → `SELECT`, xóa Null Byte (`\0`).
4. **Ẩn danh dữ liệu nhạy cảm**: Che `password`, `token`, `secret`, `authorization`, `cookie`,... thành `[REDACTED]` trước khi lưu log/chứng cứ.

---

## 5. ĐỘNG CƠ PHÁT HIỆN LUẬT CHỮ KÝ & CỬA SỔ TRƯỢT (6 DETECTORS)

Động cơ luật (`detection-engine/analyzer/rule_engine.py`) chạy tuần tự **toàn bộ 6 bộ dò** cho 4 nhóm trọng tâm:

| # | Rule ID | Nhóm trọng tâm | Cơ chế | Điểm | Mức gốc | Mẫu / Ngưỡng kích hoạt |
|---|---|---|---|---:|---|---|
| 1 | `RULE-SQLI-001` | **SQL Injection** | Signature | `80.0` | `HIGH`* | `union select`, `' or '1'='1`, `' or 1=1`, `information_schema.`, `sleep(`, `benchmark(`, `waitfor delay` |
| 2 | `RULE-XSS-001` | **XSS** | Signature | `75.0` | `HIGH` | `<script>`, `</script>`, `onload=`, `onerror=`, `javascript:`, `<iframe`, `<svg`, `document.cookie` |
| 3 | `RULE-BF-001` | **Brute Force** | Sliding Window | `70.0` | `HIGH` | $\ge 5$ lần `POST /login` trả `401` từ cùng IP trong `300 giây` |
| 4 | `RULE-SCAN-001` | **Request bất thường** | User-Agent | `60.0` | `HIGH` | `sqlmap`, `nikto`, `nmap`, `dirbuster`, `gobuster`, `wpscan`, `masscan` |
| 5 | `RULE-TRAFFIC-001` | **Request bất thường** | Sliding Window | `40.0` | `MEDIUM` | $> 100$ requests từ cùng IP trong cửa sổ `60 giây` |
| 6 | `RULE-URL-001` | **Request bất thường** | Path Probe | `35.0` | `MEDIUM` | `/.env`, `/.git/head`, `/.git/config`, `/wp-login.php`, `/phpinfo.php`, `/web.config`, `/server-status` |

*\*Lưu ý*: Công thức `RiskScorer`: $S_{\text{risk}} = \min(100.0, \sum s_i)$, phân cấp **CRITICAL** ($\ge 80$), **HIGH** ($60\text{–}79$), **MEDIUM** ($30\text{–}59$), **LOW** ($0\text{–}29$). Khi Python Engine offline, `policyEngine.js` tự chuyển sang bộ luật dự phòng nội tuyến (SQLi, XSS, Scanner).

---

## 6. ĐỘNG CƠ HỌC MÁY PHÁT HIỆN BẤT THƯỜNG (ISOLATION FOREST ML)

- **Thuật toán**: Isolation Forest không giám sát ($s(x, n) = 2^{-E(h(x))/c(n)}$), huấn luyện trên `1,200` mẫu lành tính (`n_estimators = 100`, `contamination = 0.03`, `random_state = 42`), ngưỡng hiệu chuẩn $\tau = -0.0256$.
- **11 Đặc trưng số học (`feature_extractor.py`)**: `method_code`, `status_code`, `response_time_ms`, `url_length`, `query_length`, `special_char_count`, `suspicious_token_count`, `ua_length`, `path_depth`, `rolling_req_count_60s`, `rolling_failed_login_300s` (loại trừ IP thô, cookie, secrets và internal telemetry).
- **3 chế độ (`DETECTION_ML_MODE`)**: `disabled` | `shadow` *(mặc định)* | `active`.

---

## 7. CƠ CHẾ HỢP LỰC THÍCH ỨNG, MA TRẬN QUYẾT ĐỊNH & BRUTE FORCE DVWA HIGH

### 7.1. Công thức Hợp lực (`adaptiveScorer.js`)
Hằng số: `BLOCK_THRESHOLD = 70.0`, `MONITOR_THRESHOLD = 35.0`, `ML_SYNERGY_WEIGHT = 0.15`, `MAX_STANDALONE_ML_SCORE = 48.0`.
1. **Có Rule Hit**: $R_{\text{final}} = \min(100.0,\; \max \text{score}(d) + \Delta_{\text{synergy}})$ với $\Delta_{\text{synergy}} = 0.15 \times S_{\text{ML}}$ nếu `is_anomaly` và $S_{\text{ML}} > 50$.
2. **Chỉ có ML Anomaly đơn lẻ**: $R_{\text{final}} = \min(48.0,\; 0.48 \times S_{\text{ML}}) < 70.0$ $\Rightarrow$ **chỉ `MONITOR`, không bao giờ tự chặn `403`**.
3. **Lưu lượng sạch**: $R_{\text{final}} = 0.1 \times S_{\text{ML}}$.

### 7.2. Cơ chế Brute Force DVWA mức High (`gateway/dvwaFailures.js` & `install-dvwa-high-hook.php`)
Do form Brute Force của DVWA gửi `GET` và luôn trả `HTTP 200` kể cả khi sai mật khẩu:
1. Hook PHP chèn `header('X-SG-DVWA-High-Auth: failure');` duy nhất ở nhánh xác thực sai của DVWA High.
2. Gateway đọc header, xóa khỏi phản hồi trả về client, cắt query string (giấu mật khẩu khỏi log) và đếm cửa sổ trượt `300 giây` trong `dvwaFailures.js`.
3. **Lần sai thứ 5**: Gắn `X-Security-Guard-Alert: RULE-BF-001`, lưu `trigger_request_id`, ghi cảnh báo `MONITOR` (70 điểm, `HIGH`).
4. **Từ lần thứ 6 (trong 5 phút)**: Gateway chặn ngay tại biên **`HTTP 403 Forbidden`** (`BLOCK`), trả cả `request_id` và `trigger_request_id` để đối chiếu trên Dashboard.

---

## 8. KIẾN TRÚC BẢO MẬT NỘI TẠI, XÁC THỰC & PHÂN QUYỀN (AUTH, RBAC & HARDENING)

- **Server-Side Sessions**: Session ID 256-bit (`crypto.randomBytes(32)`) lưu trong `user_sessions`, Cookie `HttpOnly; SameSite=Lax`; mật khẩu băm Bcrypt 10 rounds; chống Brute Force Dashboard (5 lần sai khóa 5 phút `429`).
- **RBAC 2 vai trò**: `ADMIN` (toàn quyền + bảo vệ bất biến không khóa/hạ quyền Admin cuối cùng) và `ANALYST` (chỉ xem & Health Check; bị từ chối `403` khi sửa đổi).
- **Hardening**: 4 OWASP Security Headers, giới hạn body `1 MB`, giới hạn batch `500` logs/lần, cô lập origin HTTPS qua Caddy (`https://localhost` vs `https://gateway.localhost`).

---

## 9. GIÁM SÁT THỜI GIAN THỰC (SSE), LƯU TRỮ KÉP & CẤU TRÚC POSTGRESQL

- **SSE (`/api/alerts/stream`)**: Phát sóng tức thì `connected`, `alert_created`, `alert_updated`, `enforcement_audit`; tự động chuyển sang Polling Fallback (3s) khi gián đoạn.
- **Lưu trữ kép**: Tự chuyển `Degraded (File Mode)` (`requests.log` / `alerts.log`) khi PostgreSQL offline.
- **8 bảng PostgreSQL**: `request_logs`, `security_alerts`, `monitored_websites`, `website_policies`, `enforcement_audit_logs`, `detection_evidence`, `users`, `user_sessions`.

---

## 10. ĐÁNH GIÁ THỰC NGHIỆM, ABLATION V2 & GIỚI HẠN PHƯƠNG PHÁP

- **Ablation v2 chống rò rỉ dữ liệu** ([benchmark-v2.md](./docs/advanced-defense/benchmark-v2.md) — 1.573 Benign + 365 Attack): Bổ sung Isolation Forest nâng **Average Precision** điểm rủi ro từ **`90.88%`** lên **`96.63%`**, Recall ngưỡng hiệu chỉnh validation tăng từ **`64.93%` (237/365)** lên **`67.67%` (247/365)**, với **`0/1.573`** cảnh báo nhầm và **`0/1.573`** chặn nhầm.
- **Giới hạn**: Bộ đếm cửa sổ trượt nằm trong RAM của tiến trình; các ca phát lại log (`demo-access-logs.js`) xác nhận chức năng đầu vào đã biết, không thay thế phép đo trên lưu lượng thực; dấu hiệu SQLi/XSS trong access log phản ánh mẫu HTTP chứ chưa khẳng định mã đã thực thi.

---
**SECURITY GUARD © 2026 — Tài liệu Lý thuyết Hoạt động & Kiến trúc Kỹ thuật**
