# Demo HTTP 403 cho DVWA và OWASP Juice Shop từ Kali

Trong VMware, nối một card mạng của Kali vào **Host-only / VMnet1**. Windows của máy demo có địa chỉ `192.168.235.1/24` trên VMnet1. Kali cần một địa chỉ khác trong mạng này.

## Khởi động trên Windows

Chạy PowerShell tại thư mục gốc của repo với Docker Desktop đang chạy.

```powershell
$env:KALI_LAB_IP = (Get-NetIPAddress -InterfaceAlias 'VMware Network Adapter VMnet1' -AddressFamily IPv4).IPAddress
$compose = @('-f','docker-compose.yml','-f','docker-compose.enforce.yml')
docker compose @compose up -d --build
docker compose @compose ps
docker compose @compose cp lab-edge:/data/caddy/pki/authorities/local/root.crt ./config/secrets/enforce-lab-ca.crt
```

Chép riêng chứng chỉ công khai `enforce-lab-ca.crt` sang thư mục hiện tại trên Kali. Dashboard dùng Caddy ở `127.0.0.1:443`. Caddy dành cho Kali phục vụ `juice.test` và `dvwa.test` ở địa chỉ VMnet1 trên TCP 443.

Nếu Windows Firewall chặn kết nối từ VMnet1, dùng PowerShell quản trị để thêm quy tắc giới hạn trong mạng lab:

```powershell
New-NetFirewallRule -DisplayName 'Security Guard VMnet1 HTTPS' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 443 -LocalAddress 192.168.235.1 -RemoteAddress 192.168.235.0/24 -InterfaceAlias 'VMware Network Adapter VMnet1'
```

## Gửi request kiểm thử trên Kali (Juice Shop & DVWA)

Thêm dòng `192.168.235.1 juice.test dvwa.test` vào `/etc/hosts` trên Kali. Trong Firefox hoặc `curl`, mở `https://juice.test/` hoặc `https://dvwa.test/`, rồi thử `/demo/high` trên cùng hostname:

```bash
curl --noproxy '*' --cacert enforce-lab-ca.crt --resolve dvwa.test:443:192.168.235.1 -i https://dvwa.test/
curl --noproxy '*' --cacert enforce-lab-ca.crt --resolve dvwa.test:443:192.168.235.1 -i https://dvwa.test/demo/high
```

Trang chính trả 200/302. Đường dẫn kiểm thử `/demo/high` trên `juice.test` và `dvwa.test` kích hoạt luật `LAB_HIGH_MARKER` với mức HIGH (75 điểm); Gateway trả `403` kèm `X-Request-Id` trước khi chuyển tới origin. Lọc website `juice_kali_lab` hoặc `dvwa_kali_lab` tại **Quản lý cảnh báo an ninh**, hoặc dán mã request vào **Phòng thủ thích ứng**.

Trên Windows, hai origin dùng các container Docker của DVWA và Juice Shop. Nếu chúng đang dừng, chạy `docker start dvwa-db-1 dvwa-dvwa-1 juice-shop-lab`. Nếu các container đã được tạo lại, sau khi khởi động stack Security Guard, gắn lại từng origin vào mạng riêng tương ứng:

```powershell
docker network connect --alias juice-origin security-guard_juice_origin juice-shop-lab
docker network connect --alias dvwa-origin security-guard_dvwa_origin dvwa-dvwa-1
```

## Form Brute Force gốc của DVWA ở mức High

Trong DVWA Security, chọn **High** rồi **Submit**. Mở **Brute Force** trong cùng phiên Firefox. Khi nhánh PHP High xác nhận thông tin đăng nhập sai, origin gắn header nội bộ `X-SG-DVWA-High-Auth: failure`. Gateway chỉ đọc tín hiệu từ origin của DVWA, bỏ query khỏi bằng chứng và xóa header nội bộ trước khi trả trang.

Với 5 kết quả thất bại trong 300 giây từ cùng IP mà Gateway quan sát được:
- Phản hồi thứ 5 có `X-Security-Guard-Alert: RULE-BF-001` và `X-Request-Id` (quyết định `MONITOR`).
- Lượt gửi form thứ 6 trở đi nhận `403 Forbidden` (quyết định `BLOCK`). JSON trả cả `request_id` của lượt bị chặn và `trigger_request_id` của lượt thứ 5.

Mở **Phòng thủ thích ứng**, dán lần lượt hai mã để đối chiếu `MONITOR` và `BLOCK`; ở **Quản lý cảnh báo an ninh**, lọc **DVWA Lab** và **Brute Force**. Khóa chỉ áp dụng cho lượt gửi form này trong 5 phút từ lúc đạt ngưỡng; bộ đếm nằm trong bộ nhớ của Gateway.

Nếu tạo lại container DVWA từ image gốc, áp dụng lại hook trên Windows từ thư mục repo:

```powershell
docker cp scripts/setup/install-dvwa-high-hook.php dvwa-dvwa-1:/tmp/install-dvwa-high-hook.php
docker exec -u 0 dvwa-dvwa-1 php /tmp/install-dvwa-high-hook.php
docker cp config/dvwa-access-log.conf dvwa-dvwa-1:/etc/apache2/conf-enabled/zz-sg-access-log.conf
docker exec -u 0 dvwa-dvwa-1 apache2ctl configtest
if ($LASTEXITCODE -eq 0) { docker exec -u 0 dvwa-dvwa-1 apache2ctl graceful }
```
