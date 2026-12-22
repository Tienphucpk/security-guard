# LÝ THUYẾT HOẠT ĐỘNG & KIẾN TRÚC KỸ THUẬT HỆ THỐNG
## DỰ ÁN: SECURITY GUARD — HỆ THỐNG GIÁM SÁT, PHÁT HIỆN HÀNH VI BẤT THƯỜNG & PHÒNG THỦ THÍCH ỨNG TRÊN WEBSITE QUA NHẬT KÝ TRUY CẬP

> **Tài liệu kỹ thuật chuyên sâu (Theory of Operation)**  
> Phạm vi trọng tâm: **Brute Force**, **SQL Injection (SQLi)**, **Cross-Site Scripting (XSS)** và **Yêu cầu HTTP bất thường** (tần suất đột biến & chuỗi thao tác lặp theo phiên).  
> Tài liệu đi kèm: [Hướng dẫn Demo & Thực nghiệm (DEMO_GUIDE.md)](./DEMO_GUIDE.md) | [Triển khai Docker HTTPS](./docs/setup/docker-https.md) | [Thực nghiệm nopCommerce](./docs/setup/nopcommerce-benchmark.md) | [Demo Kali Enforce](./docs/setup/kali-enforce.md) | [Ablation v2](./docs/advanced-defense/benchmark-v2.md)

---

## 📌 MỤC LỤC
1. [Đặt vấn đề, Phạm vi Nghiên cứu & Cơ sở Khoa học](#1-đặt-vấn-đề-phạm-vi-nghiên-cứu--cơ-sở-khoa-học)
2. [Kiến trúc Tổng thể Microservices & Triển khai Docker HTTPS](#2-kiến-trúc-tổng-thể-microservices--triển-khai-docker-https)
3. [Lý thuyết 3 Mô hình Tích hợp Website & Monitoring Gateway](#3-lý-thuyết-3-mô-hình-tích-hợp-website--monitoring-gateway)
4. [Tầng Chuẩn hóa & Giải mã Chống Né tránh (Request Normalizer)](#4-tầng-chuẩn-hóa--giải-mã-chống-né-tránh-request-normalizer)
5. [Động cơ Phát hiện Luật Chữ ký & Cửa sổ Trượt (Rule-Based Engine)](#5-động-cơ-phát-hiện-luật-chữ-ký--cửa-sổ-trượt-rule-based-engine)
6. [Động cơ Học máy Phát hiện Bất thường (Isolation Forest ML)](#6-động-cơ-học-máy-phát-hiện-bất-thường-isolation-forest-ml)
7. [Phân tích Hành vi Theo Phiên Ngữ cảnh (Session Context Modeling — nopCommerce)](#7-phân-tích-hành-vi-theo-phiên-ngữ-cảnh-session-context-modeling--nopcommerce)
8. [Cơ chế Hợp lực Thích ứng, Ma trận Quyết định & Enforcement Lab](#8-cơ-chế-hợp-lực-thích-ứng-ma-trận-quyết-định--enforcement-lab)
9. [Kiến trúc Bảo mật Nội tại, Xác thực & Phân quyền (Auth, RBAC & Hardening)](#9-kiến-trúc-bảo-mật-nội-tại-xác-thực--phân-quyền-auth-rbac--hardening)
10. [Giám sát Thời gian thực (SSE), Lưu trữ Kép & Cấu trúc PostgreSQL](#10-giám-sát-thời-gian-thực-sse-lưu-trữ-kép--cấu-trúc-postgresql)
11. [Đánh giá Thực nghiệm, Ablation v2 & Giới hạn Phương pháp](#11-đánh-giá-thực-nghiệm-ablation-v2--giới-hạn-phương-pháp)

---

## 1. ĐẶT VẤN ĐỀ, PHẠM VI NGHIÊN CỨU & CƠ SỞ KHOA HỌC

**SECURITY GUARD** giải quyết ba câu hỏi cốt lõi trong giám sát an toàn ứng dụng Web dựa trên nhật ký truy cập HTTP:
1. *Website đang ghi nhận hành vi gì?*
2. *Dấu hiệu nào khiến hệ thống phát cảnh báo hoặc quyết định chặn?*
3. *Những request / phiên nào đóng vai trò bằng chứng truy vết (`X-Request-Id` / `session_id`)?*

### 1.1. Bốn nhóm hành vi bất thường trọng tâm

| Nhóm hành vi | Dấu hiệu cốt lõi trong nhật ký truy cập | Đơn vị đánh giá |
|---|---|---|
| **1. Brute Force (Dò mật khẩu)** | Nhiều lần đăng nhập thất bại (`HTTP 401` hoặc tín hiệu thất bại xác thực từ origin) từ cùng một nguồn IP trong cửa sổ `300 giây`. | Chuỗi sự kiện theo IP |
| **2. SQL Injection (SQLi)** | Mẫu cú pháp SQL đáng ngờ (`UNION SELECT`, `' OR 1=1`, `information_schema.`, `SLEEP(`,...) trong đường dẫn/tham số sau khi giải mã chống né tránh. | Từng HTTP Request |
| **3. Cross-Site Scripting (XSS)** | Dấu hiệu chèn mã kịch bản (`<script>`, `</script>`, `onerror=`, `javascript:`, `<svg`,...) trong dữ liệu yêu cầu được ghi nhận. | Từng HTTP Request |
| **4. Yêu cầu HTTP bất thường** | Tần suất truy cập tăng đột biến (`> 100 req / 60s`), dò đường dẫn nhạy cảm (`/.env`, `../`), công cụ quét, hoặc **chuỗi thao tác lặp bất thường theo phiên** (tìm kiếm luân phiên / lặp rồi mở sản phẩm trên nopCommerce trong cửa sổ `45 giây`). | Request & Chuỗi phiên |

> **Lưu ý khoa học**: Dấu hiệu SQLi hoặc XSS trong nhật ký truy cập phản ánh **ý định/mẫu tấn công ở tầng HTTP**, chưa đủ để khẳng định mã độc đã thực thi thành công trên máy chủ đích. Chế độ chặn chủ động (`ENFORCE`) tại Gateway là lớp minh họa phản ứng sau phát hiện (*Active Enforcement*).

### 1.2. Tại sao chọn kiến trúc Lai Thích Ứng (Adaptive Hybrid Defense)?

| Hướng tiếp cận | Ưu điểm | Hạn chế cố hữu |
|---|---|---|
| **Chỉ dùng Luật Chữ ký (Rule-Based)** | Độ chuẩn xác (Precision) cao, giải thích rõ ràng, độ trễ rất thấp (~0.04 ms). | Dễ bị qua mặt bởi mã hóa lồng (Double URL Encoding), comment SQL (`UN/**/ION`), hoặc hành vi bất thường không mang chữ ký cố định. |
| **Chỉ dùng Học máy (Isolation Forest)** | Nhận diện sai lệch thống kê trong không gian đặc trưng mà không cần nhãn tấn công. | Có nguy cơ báo động giả trên URL hợp lệ phức tạp; không nên tự ý trả `403` độc lập. |
| **Adaptive Hybrid (Security Guard)** | Kết hợp **Chuẩn hóa đa tầng + 8 Luật chữ ký + Isolation Forest + Ngữ cảnh phiên + Giới hạn trần an toàn cho ML đơn lẻ**, giúp nâng hạng rủi ro (Average Precision tăng từ `90.88%` lên `96.63%`) mà vẫn duy trì **0% chặn nhầm**. | Cần theo dõi độ trễ nội tuyến (~12 ms) và hiệu chuẩn ngưỡng khi đổi miền dữ liệu. |

---

## 2. KIẾN TRÚC TỔNG THỂ MICROSERVICES & TRIỂN KHAI DOCKER HTTPS

Hệ thống hỗ trợ hai chế độ triển khai: **Docker Compose + Caddy HTTPS (`443/tcp`)** *(khuyến nghị cho vận hành & demo chuẩn)* và **Native Windows** (`start-all.bat`).

```mermaid
flowchart TB
    Client["👤 Trình duyệt Quản trị / Client<br/>(https://localhost, https://nopcommerce.localhost)"]
    Kali["🐉 Máy tấn công Kali Linux (VMnet1)<br/>(https://enforce.test, juice.test, dvwa.test)"]

    subgraph EdgeTLS["1. Tầng Biên TLS (Caddy Reverse Proxy — TCP 443)"]
        CADDY["🔒 Caddy Edge (127.0.0.1:443)<br/>• https://localhost → Dashboard + API + SSE<br/>• https://gateway.localhost → Gateway<br/>• https://nopcommerce.localhost → Gateway"]
        LAB_CADDY["🔒 Lab Caddy (VMnet1:443)<br/>• enforce.test / juice.test / dvwa.test"]
    end

    subgraph Proxy["2. Tầng Kiểm soát Biên (Monitoring Gateway :8080)"]
        GW["🛡️ Monitoring Gateway (Node.js)<br/>• Path / Host / Cookie / Referer Routing<br/>• SSRF Validator & Payload Limit (1MB)<br/>• DVWA High Failure Tracker (dvwaFailures.js)<br/>• Redirect & Set-Cookie Sanitization"]
    end

    subgraph Targets["3. Website Mục tiêu (Isolated Docker Networks)"]
        NOP["🛒 nopCommerce 4.90.8<br/>(Catalog Session Benchmark)"]
        LABS["🧪 Security Labs<br/>DVWA (:4102) | Juice Shop (:4101)<br/>WebGoat (:4103) | Enforce Lab"]
    end

    subgraph Core["4. Tầng Điều phối & Chính sách (Web App :3000)"]
        API["Express Core API & RBAC"]
        NORM["Request Normalizer<br/>(URL x3, HTML, SQL Comment, Redact)"]
        PE["Policy Engine & Adaptive Scorer<br/>(Priority 1 → 2 → 3 + Fallback Rules)"]
        CTX["Session Context Engine<br/>(catalogSequence.js: progress/timed/sequence/count)"]
        SSE["AlertStream (SSE)"]
    end

    subgraph AI["5. Tầng Phân tích & Học máy (Detection Engine :5000)"]
        RE["Rule Engine (8 Detectors + RiskScorer)"]
        ML["Isolation Forest ML (11 Features, v1.0.0)"]
    end

    subgraph Storage["6. Tầng Lưu trữ & Giao diện"]
        DB[("PostgreSQL (:5432)<br/>Least-Privilege App Role<br/>8 Core Tables")]
        DASH["📊 React 18 + Vite Dashboard<br/>Alerts | Websites | Adaptive Defense |<br/>nopCommerce Sessions | RBAC"]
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
    GW --> Targets
    GW -.->|"Async Telemetry /api/ingest/events"| API
    API --> CTX --> DB
    PE --> DB
    API --> SSE --> DASH
```

### Đặc điểm kiến trúc bảo mật khi chạy Docker HTTPS (`docs/setup/docker-https.md`)
- **Cô lập Origin quản trị**: Dashboard và API/SSE dùng chung `https://localhost`, trong khi Gateway phục vụ ở hostname riêng (`https://gateway.localhost`, `https://nopcommerce.localhost`,...) để cô lập nội dung website được proxy khỏi cookie phiên quản trị.
- **Bề mặt mạng tối giản**: Chỉ container `edge` (và `lab-edge` khi bật Kali Lab) công bố cổng TCP `443`. PostgreSQL, Detection Engine, Web App và Dashboard chỉ giao tiếp trong mạng Docker nội bộ.
- **Quản lý bí mật & Đặc quyền tối thiểu**: Khóa ngẫu nhiên sinh qua `scripts/setup/prepare-docker.cjs` lưu trong `config/secrets/` (đã nằm trong `.gitignore`); Web App kết nối PostgreSQL bằng tài khoản không có quyền superuser (`database/grant-app-access.sql`); tài khoản `admin` khởi tạo qua `--password-stdin` (mật khẩu $\ge 14$ ký tự).

---

## 3. LÝ THUYẾT 3 MÔ HÌNH TÍCH HỢP WEBSITE & MONITORING GATEWAY

| Mô hình tích hợp | Cơ chế hoạt động | Hỗ trợ chặn 403 (`ENFORCE`) | Ứng dụng điển hình |
|---|---|:---:|---|
| **`REVERSE_PROXY`** | Lưu lượng đi qua Gateway `:8080` (hoặc Caddy HTTPS) trước khi tới origin. | ✅ Có | DVWA, Juice Shop, WebGoat, nopCommerce, Enforcement Lab |
| **`APPLICATION_AGENT`** | Middleware `agents/node-agent` gắn trong Express, hàng đợi tối đa 500 sự kiện, ký `HMAC-SHA256` (`X-Agent-Signature: t=<ts>,v1=<hex>`), che mật khẩu/token trước khi gửi. | ❌ Chỉ giám sát | Ứng dụng Node.js/Express nội bộ |
| **`LOG_INGESTION`** | Đẩy log định dạng chuẩn/JSON vào `POST /api/ingest/logs` qua `logParser.js` (ví dụ `demo-access-logs.js`). | ❌ Chỉ giám sát | Phân tích hậu kiểm / nhật ký Apache, Nginx |

### Cơ chế định tuyến & tương thích Proxy trong `gateway/server.js`
1. **Định tuyến 4 lớp ưu tiên**: Header `X-Website-Id` $\rightarrow$ Path Prefix `/site/:website_id/*` $\rightarrow$ Host Header Mapping (cache TTL 10s) $\rightarrow$ Cookie `secguard_site` / Header `Referer` (hỗ trợ SPA tải tài nguyên tĩnh và AJAX).
2. **Xử lý Sub-path & Redirect**: Tự động bảo toàn base path (`/WebGoat`, `/WebWolf`) và viết lại header `Location` cho phản hồi `301/302/303/307/308`.
3. **Chuẩn hóa `Set-Cookie`**: Gỡ bỏ thuộc tính `domain=...` và hạ `SameSite=Strict` thành `SameSite=Lax` để phiên đăng nhập hoạt động ổn định qua reverse proxy.
4. **Chống SSRF (`ssrfValidator.js`)**: Kiểm tra DNS và chặn dải IP nội bộ/loopback/cloud metadata cho external upstreams.
5. **Fail-Open**: Nếu Policy Engine quá thời gian chờ (`1000 ms`), Gateway cho phép request đi qua kèm cờ `degraded: true` để tránh làm gián đoạn dịch vụ.

---

## 4. TẦNG CHUẨN HÓA & GIẢI MÃ CHỐNG NÉ TRÁNH (REQUEST NORMALIZER)

Mọi URL và tham số truy vấn đều qua đường ống 4 bước trong `web-app/src/services/requestNormalizer.js` trước khi đối chiếu luật:

1. **Giải mã URL đệ quy (`recursiveUrlDecode`, tối đa 3 vòng)**: Chuyển `+` thành khoảng trắng và lặp `decodeURIComponent()` (ví dụ `%2527%2520OR%25201%253D1` $\rightarrow$ `%27%20OR%201%3D1` $\rightarrow$ `' OR 1=1`).
2. **Giải mã thực thể HTML (`decodeHtmlEntities`)**: Giải mã `&lt;`, `&gt;`, `&quot;`, `&#39;`, `&#x27;`, `&#60;`, `&#x3c;`, `&amp;` về ký tự gốc để lật tẩy XSS mã hóa HTML.
3. **Chuẩn hóa cú pháp SQL bị chèn comment (`normalizeSqlSyntax`)**: Khôi phục `UN/**/ION` $\rightarrow$ `UNION`, `SEL/**/ECT` $\rightarrow$ `SELECT`, `OR/**/DER` $\rightarrow$ `ORDER`, `FR/**/OM` $\rightarrow$ `FROM`, `WH/**/ERE` $\rightarrow$ `WHERE`; thay các khối `/*...*/` còn lại bằng khoảng trắng và xóa Null Byte (`\0`).
4. **Ẩn danh dữ liệu nhạy cảm (`redactObject`, `redactUrlQuery`, `sanitizeHeaders`)**: Thay thế giá trị các trường `password`, `token`, `secret`, `authorization`, `cookie`, `credit_card`, `cvv`, `ssn`,... thành `[REDACTED]` trước khi lưu vào chứng cứ và audit logs.

---

## 5. ĐỘNG CƠ PHÁT HIỆN LUẬT CHỮ KÝ & CỬA SỔ TRƯỢT (RULE-BASED ENGINE)

Động cơ luật (`detection-engine/analyzer/rule_engine.py`) chạy **toàn bộ 8 bộ dò tuần tự** (không dừng sớm ở luật đầu tiên) để bắt trọn các tấn công đa vector:

| # | Rule ID | Nhóm phát hiện | Cơ chế | Điểm | Mức gốc | Mẫu / Ngưỡng kích hoạt |
|---|---|---|---|---:|---|---|
| 1 | `RULE-CMDI-001` | **Command Injection** | Signature | `85.0` | `CRITICAL` | `; whoami`, `| id`, `&& cat `, `powershell -enc`, `cmd.exe /c`, `/bin/bash`, `/bin/sh` |
| 2 | `RULE-SQLI-001` | **SQL Injection** | Signature | `80.0` | `HIGH`* | `union select`, `' or '1'='1`, `' or 1=1`, `information_schema.`, `sleep(`, `benchmark(`, `waitfor delay` |
| 3 | `RULE-XSS-001` | **Cross-Site Scripting** | Signature | `75.0` | `HIGH` | `<script>`, `</script>`, `onload=`, `onerror=`, `javascript:`, `<iframe`, `<svg`, `document.cookie` |
| 4 | `RULE-TRAV-001` | **Path Traversal / LFI** | Signature | `75.0` | `HIGH` | `../`, `..\`, `%2e%2e%2f`, `/etc/passwd`, `/etc/shadow`, `windows/win.ini`, `boot.ini` |
| 5 | `RULE-BF-001` | **Brute Force Login** | Sliding Window | `70.0` | `HIGH` | $\ge 5$ lần `POST /login` trả `401` từ cùng IP trong `300 giây` (5 phút) |
| 6 | `RULE-SCAN-001` | **Security Scanner** | User-Agent | `60.0` | `HIGH` | `sqlmap`, `nikto`, `nmap`, `dirbuster`, `gobuster`, `wpscan`, `masscan` |
| 7 | `RULE-TRAFFIC-001` | **Abnormal Traffic Rate** | Sliding Window | `40.0` | `MEDIUM` | $> 100$ requests từ cùng IP trong cửa sổ `60 giây` |
| 8 | `RULE-URL-001` | **Suspicious URL Probe** | Path Probe | `35.0` | `MEDIUM` | `/.env`, `/.git/head`, `/.git/config`, `/wp-login.php`, `/phpinfo.php`, `/web.config`, `/server-status` |

*\*Lưu ý*: Theo công thức `RiskScorer`, $S_{\text{risk}} = \min\!\left(100.0,\; \sum_{i} s_i\right)$ với ngưỡng phân cấp: **CRITICAL** ($\ge 80$), **HIGH** ($60\text{–}79$), **MEDIUM** ($30\text{–}59$), **LOW** ($0\text{–}29$). Do đó `RULE-SQLI-001` (`80` điểm) cho mức cảnh báo tổng hợp **`CRITICAL`**.

> **Khả năng chịu lỗi (Fallback Rules)**: Nếu Python Detection Engine offline hoặc quá `600 ms`, `policyEngine.js` tự động chạy 5 bộ luật dự phòng nội tuyến (SQLi, XSS, Path Traversal, Command Injection, Scanner) bằng Regex thuần Node.js.

---

## 6. ĐỘNG CƠ HỌC MÁY PHÁT HIỆN BẤT THƯỜNG (ISOLATION FOREST ML)

### 6.1. Nguyên lý Isolation Forest
Thuật toán học không giám sát **Isolation Forest** cô lập điểm dữ liệu bằng các lát cắt ngẫu nhiên trên rừng $T$ cây phân lập (*iTrees*). Điểm bất thường có đường đi trung bình $E(h(x))$ từ gốc tới lá ngắn hơn nhiều so với điểm bình thường:

$$s(x, n) = 2^{-\frac{E(h(x))}{c(n)}}$$

Trong `scikit-learn`, `decision_function(X)` trả về `raw_score`. Nếu `raw_score < effective_threshold`, mẫu được gắn cờ ngoại lai (`is_anomaly = True`).

### 6.2. Vector 11 Đặc trưng số học (`feature_extractor.py`, Schema v1.0)
Loại trừ hoàn toàn IP thô, cookie, mật khẩu và các route telemetry nội bộ (`/api/health`, `/api/logs`, `/api/alerts`):

| STT | Đặc trưng | Ý nghĩa phát hiện |
|---:|---|---|
| 1 | `method_code` | Mã hóa phương thức HTTP (`GET=0`, `POST=1`, ..., `Other=7`) |
| 2 | `status_code` | Mã phản hồi HTTP (`100..599`), nhận diện chuỗi lỗi `401/403/404/500` |
| 3 | `response_time_ms` | Độ trễ phản hồi (cắt ngưỡng `0..60000 ms`), hỗ trợ phát hiện Time-based SQLi/DoS |
| 4 | `url_length` | Độ dài URL sau unquote |
| 5 | `query_length` | Độ dài phần query string sau dấu `?` |
| 6 | `special_char_count` | Đếm mật độ 22 ký tự đặc biệt cú pháp mã độc (`'`, `"`, `<`, `>`, `;`, `%`, `$`, `|`, ...) |
| 7 | `suspicious_token_count` | Đếm sự xuất hiện của 30 từ khóa nghi vấn trong URL + User-Agent |
| 8 | `ua_length` | Độ dài chuỗi `User-Agent` |
| 9 | `path_depth` | Độ sâu cấp thư mục trong đường dẫn |
| 10 | `rolling_req_count_60s` | Tổng số request từ cùng IP trong `60 giây` gần nhất |
| 11 | `rolling_failed_login_300s` | Số lần `POST /login` trả `401` từ cùng IP trong `300 giây` gần nhất |

### 6.3. Siêu tham số & Ánh xạ điểm (`model_metadata.json`)
- **Siêu tham số**: `n_estimators = 100`, `contamination = 0.03`, `random_state = 42`, huấn luyện trên `1,200` mẫu lành tính.
- **Ngưỡng hiệu chuẩn**: $\tau = \text{effective\_threshold} = -0.0256$.
- **Ánh xạ thang 0–100**:
  $$S_{\text{ML}} = \begin{cases} \text{clip}\!\left(60.0 + \min\!\left(40.0,\; |\text{raw\_score} - \tau| \times 120.0\right),\; 0,\; 100\right), & \text{raw\_score} < \tau \\ \text{clip}\!\left(\max\!\left(0.0,\; 50.0 - \text{raw\_score} \times 80.0\right),\; 0,\; 100\right), & \text{raw\_score} \ge \tau \end{cases}$$
- **3 chế độ vận hành (`DETECTION_ML_MODE`)**: `disabled` | `shadow` *(mặc định — chạy ngầm phục vụ chấm điểm & đối chiếu)* | `active` *(sinh thêm phát hiện `RULE-ML-001`)*.

---

## 7. PHÂN TÍCH HÀNH VI THEO PHIÊN NGỮ CẢNH (SESSION CONTEXT MODELING — NOPCOMMERCE)

Nhiều hành vi bất thường (như bot cào dữ liệu, tự động dò giá/tồn kho) chỉ dùng `GET` trả `HTTP 200` và không chứa ký tự SQLi/XSS. Để phát hiện nhóm hành vi này, Security Guard bổ sung lớp **Phân tích Ngữ cảnh Phiên (`web-app/src/services/catalogSequence.js`)** thực nghiệm trên cửa hàng thương mại điện tử thật **nopCommerce 4.90.8** trong cửa sổ quan sát **45 giây**.

### Nguyên tắc bảo vệ quyền riêng tư theo phiên
- Gateway chuẩn hóa chữ hoa/thường và khoảng trắng của từ khóa tìm kiếm, sau đó băm bằng **HMAC riêng theo từng phiên** để so sánh mẫu lặp mà không lộ từ khóa gốc hay thông tin nhạy cảm ra API bằng chứng.
- Mã sản phẩm (`product`) chỉ được gắn sau khi origin xác nhận trang chi tiết trả `HTTP 200`.

### 4 Cấp độ Mô hình Ngữ cảnh (Tiến hóa thực nghiệm)

| Chế độ | Logic phát hiện trong cửa sổ `45 giây` | Điểm mạnh / Khắc phục hạn chế |
|---|---|---|
| **`count`** | Cảnh báo nếu có $\ge 4$ lượt tìm kiếm trước khi mở trang sản phẩm. | Đơn giản nhưng dễ báo nhầm người dùng tinh chỉnh từ khóa nhiều lần. |
| **`sequence`** | Kiểm tra 3 mẫu chuỗi rõ ràng:<br>• `same_keyword`: cùng 1 từ khóa $\ge 3$ lượt liên tiếp trước khi mở sản phẩm.<br>• `alternating_keywords`: 2 từ khóa luân phiên $\ge 4$ lượt liên tiếp.<br>• `repeated_search_view`: 3 chu kỳ liên tiếp *(tìm cùng từ khóa $\rightarrow$ xem sản phẩm)*. | Phân biệt được thao tác tinh chỉnh từ khóa tự nhiên với lặp máy móc. |
| **`timed`** | Bổ sung nhịp thời gian cho nhánh lặp từ khóa (`rapid_same_keyword`, `rapid_keyword_with_gap`, cho phép 1 bước xen giữa): khoảng cách 2 bước liên tiếp $\le 1450\text{ ms}$, độ chênh lệch giữa khoảng dài nhất và ngắn nhất (`gapSpreadMs`) $\le 650\text{ ms}$, mở sản phẩm trong $\le 2400\text{ ms}$ sau lượt tìm cuối. | Phát hiện nhịp gửi đều đặc trưng của script tự động; tránh nhầm với người dùng tải lại trang chậm. |
| **`progress`** *(Mặc định)* | Đánh giá quá trình quay lại **cùng sản phẩm**:<br>• `repeated_product_returns`: cùng từ khóa chiếm đa số và quay lại cùng sản phẩm qua $\ge 3$ lượt xem liên tiếp, hoặc $\ge 2$ lượt xem với tổng $\ge 4$ lượt tìm từ khóa đó (đổi sản phẩm sẽ kết thúc chuỗi).<br>• `sustained_search_repeats`: tìm cùng 1 từ khóa $\ge 5$ lần liên tiếp trong cùng đợt.<br>• Giữ nguyên nhánh `alternating_keywords` ($\ge 4$ lượt luân phiên). | Chịu được khoảng nghỉ dài của bot chậm, đồng thời giảm mạnh cảnh báo nhầm với thao tác thủ công nhanh đơn lẻ. |

---

## 8. CƠ CHẾ HỢP LỰC THÍCH ỨNG, MA TRẬN QUYẾT ĐỊNH & ENFORCEMENT LAB

### 8.1. Thứ tự Ưu tiên & Công thức Hợp lực (`adaptiveScorer.js`)
Hệ thống đánh giá theo 3 tầng ưu tiên nghiêm ngặt: **Priority 1 (Custom Admin Policy)** $\rightarrow$ **Priority 2 (Deterministic Rule Hits)** $\rightarrow$ **Priority 3 (Isolation Forest ML)**.

Các hằng số chuẩn: `BLOCK_THRESHOLD = 70.0`, `MONITOR_THRESHOLD = 35.0`, `ML_SYNERGY_WEIGHT = 0.15`, `MAX_STANDALONE_ML_SCORE = 48.0`.

1. **Khi có Rule Hit ($|D_{\text{rule}}| > 0$)**:
   $$R_{\text{final}} = \min\!\left(100.0,\; \max_{d \in D_{\text{rule}}} \text{score}(d) + \Delta_{\text{synergy}}\right), \quad \Delta_{\text{synergy}} = \begin{cases} 0.15 \times S_{\text{ML}}, & \text{is\_anomaly} \land S_{\text{ML}} > 50 \\ 0, & \text{ngược lại} \end{cases}$$
2. **Khi chỉ có ML Anomaly đơn lẻ ($|D_{\text{rule}}| = 0 \land \text{is\_anomaly} = \text{true}$)**:
   $$R_{\text{final}} = \min\!\left(48.0,\; 0.48 \times S_{\text{ML}}\right) < 70.0$$
   $\Rightarrow$ **Bảo đảm toán học**: ML đơn lẻ chỉ tạo `MONITOR` để chuyên viên điều tra, **không bao giờ tự ý chặn 403**.
3. **Lưu lượng bình thường**: $R_{\text{final}} = 0.1 \times S_{\text{ML}}$.

### 8.2. Ma trận Quyết định cuối cùng

| Điều kiện | `MONITOR_ONLY` | `ENFORCE` |
|---|---|---|
| Custom Policy `ALLOW` | `ALLOW` (200) | `ALLOW` (200) |
| Custom Policy `BLOCK` | `MONITOR` (200) + Audit | **`BLOCK` (403)** + Audit |
| $R_{\text{final}} \ge 70.0$ và có Rule Hit | `MONITOR` (200) + Audit | **`BLOCK` (403)** + Audit |
| $35.0 \le R_{\text{final}} < 70.0$ (hoặc ML/Context đơn lẻ) | `MONITOR` (200) | `MONITOR` (200) |
| $R_{\text{final}} < 35.0$ | `ALLOW` (200) | `ALLOW` (200) |

### 8.3. Cơ chế Brute Force DVWA mức High & Kali Enforcement Lab (`gateway/dvwaFailures.js`)
- **Enforcement Marker (`LAB_HIGH_MARKER`)**: Trên môi trường lab Kali (`enforce.test`, `juice.test`, `dvwa.test`), đường dẫn kiểm thử `/demo/high` kích hoạt luật định trước mức `HIGH` (75 điểm) để minh họa đường dẫn chặn `403` và đối chiếu `X-Request-Id` *(kết quả này dùng để minh họa phản ứng chặn, không tính vào độ chính xác phát hiện của 4 nhóm)*.
- **DVWA Brute Force mức High**: Khi nhánh PHP High xác nhận đăng nhập sai (`install-dvwa-high-hook.php`), origin gắn header tín hiệu nội bộ. Gateway đọc tín hiệu, bỏ query khỏi bằng chứng, gỡ header nội bộ trước khi trả client, và đếm trong `dvwaFailures.js`:
  - Đạt **5 lần thất bại trong 300 giây** từ cùng IP $\rightarrow$ lượt thứ 5 gắn `X-Security-Guard-Alert: RULE-BF-001` (`MONITOR`).
  - Từ lượt gửi form thứ 6 trở đi trong vòng 5 phút $\rightarrow$ Gateway chặn **`403 Forbidden`** (`BLOCK`), trả cả `request_id` (lượt bị chặn) và `trigger_request_id` (lượt thứ 5 kích hoạt) để đối chiếu trực tiếp trên Dashboard.

---

## 9. KIẾN TRÚC BẢO MẬT NỘI TẠI, XÁC THỰC & PHÂN QUYỀN (AUTH, RBAC & HARDENING)

1. **Server-Side Sessions**: Session ID 256-bit (`crypto.randomBytes(32)`) lưu trong `user_sessions`, Cookie `HttpOnly`, `SameSite=Lax`.
2. **Mật khẩu Bcrypt**: Băm 10 salt rounds, không bao giờ lưu plaintext hay trả `password_hash` qua API.
3. **Chống Brute Force đăng nhập Dashboard**: Khóa tạm thời 5 phút (`429 Too Many Requests`) sau 5 lần sai liên tiếp; thông báo lỗi đồng nhất chống *Username Enumeration*.
4. **Phân quyền RBAC (2 vai trò)**:
   - **`ADMIN`**: Toàn quyền xem, xử lý vòng đời cảnh báo (`Acknowledge`/`Resolve`/`Reopen`), chuyển `MONITOR_ONLY ↔ ENFORCE`, tạo/xóa chính sách, đăng ký website, quản trị người dùng (`/api/users`). Bảo vệ bất biến: **không thể khóa hoặc hạ quyền tài khoản `ADMIN` đang hoạt động cuối cùng**.
   - **`ANALYST`**: Quyền xem toàn bộ Dashboard, Logs, Alerts, Evidence, nopCommerce Sessions, chạy Health Check (`/verify`), nhưng bị từ chối `403 Forbidden` khi sửa đổi cấu hình bảo mật, chính sách hoặc tài khoản.
5. **Hardening**: 4 OWASP Security Headers (`X-Content-Type-Options`, `X-Frame-Options`, `X-XSS-Protection`, `Referrer-Policy`), giới hạn body `1 MB` (`413`), giới hạn batch `500` logs/lần, xác thực nội bộ bằng `X-Gateway-Secret` và Agent bằng `HMAC-SHA256`.

---

## 10. GIÁM SÁT THỜI GIAN THỰC (SSE), LƯU TRỮ KÉP & CẤU TRÚC POSTGRESQL

- **Server-Sent Events (`/api/alerts/stream`)**: Phát sóng tức thì các sự kiện `connected`, `alert_created`, `alert_updated`, `enforcement_audit` tới React Dashboard. Tự động chuyển sang **Polling Fallback (3 giây)** khi mất kết nối SSE.
- **Lưu trữ kép**: Nếu PostgreSQL tạm gián đoạn, Web App ghi dự phòng xuống `web-app/logs/requests.log` và `alerts.log`, hiển thị `Degraded (File Mode)`.
- **8 Bảng PostgreSQL cốt lõi**: `request_logs`, `security_alerts`, `monitored_websites`, `website_policies`, `enforcement_audit_logs`, `detection_evidence`, `users`, `user_sessions`.

---

## 11. ĐÁNH GIÁ THỰC NGHIỆM, ABLATION V2 & GIỚI HẠN PHƯƠNG PHÁP

### 11.1. Nghiên cứu Triệt tiêu Chống Rò rỉ Dữ liệu — Ablation v2 (`docs/advanced-defense/benchmark-v2.md`)
Gộp 2.000 bản ghi tổng hợp, loại 62 bản ghi xung đột nhãn/họ tấn công $\rightarrow$ còn **1.573 mẫu lành tính** và **365 mẫu tấn công**. Đánh giá theo cross-validation tách họ tấn công (mỗi fold giữ lại 1 họ tấn công để test, 1 họ để hiệu chỉnh, kiểm tra cứng không trùng method + URL sau chuẩn hóa giữa các phân vùng; huấn luyện lại Isolation Forest trên tập lành tính từng fold):

| Chỉ số trên tập test (Ablation v2) | Luật + Chuẩn hóa | Luật + Chuẩn hóa + Isolation Forest |
|---|---:|---:|
| **Average Precision của điểm rủi ro** | 90.88% | **96.63%** (+5.75%) |
| **Recall cảnh báo ở ngưỡng hiện hành** | 88.77% (324/365) | 88.77% (324/365) |
| **Recall chặn ở ngưỡng hiện hành** | 86.85% (317/365) | 86.85% (317/365) |
| **Recall cảnh báo ở ngưỡng hiệu chỉnh trên validation (FPR budget 1%)** | 64.93% (237/365) | **67.67% (247/365)** (+10 ca) |
| **Cảnh báo nhầm (ở cả hai cách đặt ngưỡng)** | **0 / 1.573** | **0 / 1.573** |
| **Chặn nhầm (ở ngưỡng hiện hành)** | **0 / 1.573** | **0 / 1.573** |

*Nhận xét khoa học*: Bổ sung Isolation Forest **cải thiện rõ rệt khả năng xếp hạng rủi ro** (Average Precision tăng từ `90.88%` lên `96.63%`) và phát hiện thêm 10 ca đúng thuộc nhóm Path Traversal khi hiệu chỉnh ngưỡng ngoài tập test, giúp ưu tiên điều tra SOC hiệu quả hơn mà không gây thêm báo động giả.

### 11.2. Mốc Benchmark lịch sử & Hiệu năng vận hành
- **Benchmark 300 mẫu (`datasets/benchmark/test.jsonl`)**: Adaptive Hybrid đạt **Accuracy 93.67%**, **Precision 100.0%**, **Recall 81.0%**, **F1 89.50%**, **FPR 0.0%**, độ trễ nội tuyến trung bình **12.01 ms** (P95: `16.12 ms`), tỷ lệ chặn thành công **78.0%** (False Block: **0.0%**).
- **Tập Holdout Unseen v3 (Phase 8)**: Accuracy **93.75%**, Precision **94.87%**, Recall **92.50%**, F1 **93.67%**; độ trễ HTTP RTT p50 trên Windows sau chuẩn hóa IPv4 `127.0.0.1` đạt **`3.75 ms`**.

### 11.3. Giới hạn cần nêu rõ khi bảo vệ
1. Các ca phát lại log (`demo-access-logs.js`) xác nhận chức năng đầu vào đã biết, không thay thế phép đo Precision/Recall trên lưu lượng thực.
2. Luật SQLi/XSS trong luồng nhập access log chỉ quan sát nội dung xuất hiện trong URL/query được ghi lại.
3. Bộ đếm cửa sổ trượt (Brute Force, Abnormal Traffic, DVWA High failure state) nằm trong bộ nhớ tiến trình; khi khởi động lại dịch vụ bộ đếm được reset.
4. FPR bằng 0 trên tập dữ liệu tổng hợp chưa khẳng định FPR bằng 0 trong mọi môi trường triển khai thực tế — cần tiếp tục lặp lại giao thức đo trên website độc lập.

---
**SECURITY GUARD © 2026 — Tài liệu Lý thuyết Hoạt động & Kiến trúc Kỹ thuật**
