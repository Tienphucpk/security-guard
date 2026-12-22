# Demo HTTP 403 từ Kali

Trong VMware, nối một card mạng của Kali vào **Host-only / VMnet1**. Windows của máy demo có địa chỉ `192.168.235.1/24` trên VMnet1. Kali cần một địa chỉ khác trong mạng này.

## Khởi động trên Windows

Chạy PowerShell tại thư mục gốc của repo với Docker Desktop đang chạy.

```powershell
$env:KALI_LAB_IP = (Get-NetIPAddress -InterfaceAlias 'VMware Network Adapter VMnet1' -AddressFamily IPv4).IPAddress
$compose = @('-f','docker-compose.yml','-f','docker-compose.nopcommerce.yml','-f','docker-compose.enforce.yml')
docker compose @compose up -d --build
docker compose @compose ps
docker compose @compose cp lab-edge:/data/caddy/pki/authorities/local/root.crt ./config/secrets/enforce-lab-ca.crt
```

Chép riêng chứng chỉ công khai `enforce-lab-ca.crt` sang thư mục hiện tại trên Kali. Dashboard và nopCommerce dùng Caddy ở `127.0.0.1:443`. Caddy dành cho Kali chỉ phục vụ `enforce.test` ở địa chỉ VMnet1 trên TCP 443.

Nếu Windows Firewall chặn kết nối từ VMnet1, dùng PowerShell quản trị để thêm quy tắc giới hạn trong mạng lab:

```powershell
New-NetFirewallRule -DisplayName 'Security Guard VMnet1 HTTPS' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 443 -LocalAddress 192.168.235.1 -RemoteAddress 192.168.235.0/24 -InterfaceAlias 'VMware Network Adapter VMnet1'
```

## Gửi hai request trên Kali

```bash
curl --noproxy '*' --cacert enforce-lab-ca.crt --resolve enforce.test:443:192.168.235.1 -i https://enforce.test/
curl --noproxy '*' --cacert enforce-lab-ca.crt --resolve enforce.test:443:192.168.235.1 -i https://enforce.test/demo/high
```

Trang chính trả 200. Khi chạy cấu hình lab, đường dẫn kiểm thử trên enforce.test, juice.test và dvwa.test kích hoạt luật `LAB_HIGH_MARKER` với mức HIGH, điểm cơ sở 75. Gateway trả 403 và mã `X-Request-Id` trước khi chuyển tới origin. Đọc điểm cuối cùng ở trường `risk_score` của phản hồi.

### Juice Shop và DVWA từ Kali

Thêm dòng `192.168.235.1 juice.test dvwa.test` vào `/etc/hosts` trên Kali. Hai hostname dùng chung CA với enforce.test. Trong Firefox, mở `https://juice.test/` hoặc `https://dvwa.test/`, rồi mở `/demo/high` trên cùng hostname. Lọc website `juice_kali_lab` hoặc `dvwa_kali_lab` tại **Quản lý cảnh báo an ninh**, hoặc dán mã request vào **Phòng thủ thích ứng**.

Trên Windows, hai origin dùng các container hiện có của lab. Nếu chúng đang dừng, chạy `docker start dvwa-db-1 dvwa-dvwa-1 juice-shop-lab`. Nếu các container đã được tạo lại, sau khi khởi động stack Security Guard, gắn lại từng origin vào mạng riêng tương ứng (chỉ chạy cho container chưa nối mạng):

```powershell
docker network connect --alias juice-origin security-guard_juice_origin juice-shop-lab
docker network connect --alias dvwa-origin security-guard_dvwa_origin dvwa-dvwa-1
```

## Đối chiếu trên Windows

### Form Brute Force gốc của DVWA ở mức High

Trong DVWA Security, chọn **High** rồi **Submit**. Mở **Brute Force** trong cùng phiên Firefox. Khi nhánh PHP High xác nhận thông tin đăng nhập sai, origin gắn tín hiệu vào phản hồi nội bộ. Gateway chỉ đọc tín hiệu từ origin của DVWA, bỏ query khỏi bằng chứng và bỏ header nội bộ trước khi trả trang.

Trong một phiên demo thủ công, dùng một giá trị thử cố định sai cho tài khoản lab của mình. Với 5 kết quả thất bại trong 300 giây từ cùng IP mà Gateway quan sát được, phản hồi thứ 5 có `X-Security-Guard-Alert: RULE-BF-001` và `X-Request-Id`. Lượt gửi form tiếp theo nhận 403. JSON trả cả `request_id` của lượt bị chặn và `trigger_request_id` của lượt thứ 5. Mở **Phòng thủ thích ứng**, dán lần lượt hai mã để đối chiếu MONITOR và BLOCK; ở **Quản lý cảnh báo an ninh**, lọc DVWA Lab và Brute Force. Việc xem lại trang form không tự tạo một lần xác thực.

Khóa chỉ áp dụng cho lượt gửi form này, trong 5 phút từ lúc đạt ngưỡng. Bộ đếm nằm trong bộ nhớ của Gateway và mất khi khởi động lại Gateway. Nếu VMware/Docker dùng NAT, các máy khách có thể xuất hiện với cùng một IP ở Gateway.

Nếu tạo lại container DVWA từ image gốc, áp dụng lại tích hợp trên Windows từ thư mục repo (không cần làm khi chỉ stop/start):

```powershell
docker cp scripts/setup/install-dvwa-high-hook.php dvwa-dvwa-1:/tmp/install-dvwa-high-hook.php
docker exec -u 0 dvwa-dvwa-1 php /tmp/install-dvwa-high-hook.php
docker cp config/dvwa-access-log.conf dvwa-dvwa-1:/etc/apache2/conf-enabled/zz-sg-access-log.conf
docker exec -u 0 dvwa-dvwa-1 apache2ctl configtest
if ($LASTEXITCODE -eq 0) { docker exec -u 0 dvwa-dvwa-1 apache2ctl graceful }
```

Đăng nhập [dashboard](https://localhost/) với quyền ADMIN hoặc ANALYST. Trong **Phòng thủ thích ứng**, dán toàn bộ `X-Request-Id` vào **Dán Request ID**. Kiểm tra cùng website `enforce_lab`, quyết định `BLOCK`, luật `LAB_HIGH_MARKER (HIGH)` và điểm rủi ro. Chọn **Chi tiết** để đọc bằng chứng chấm điểm. Website `nopcommerce_benchmark` tiếp tục dùng `MONITOR_ONLY`.
