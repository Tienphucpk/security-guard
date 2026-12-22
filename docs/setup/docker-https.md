# Triển khai Security Guard bằng Docker và HTTPS

Compose mặc định chỉ công bố TCP 443 trên `127.0.0.1`. Dashboard và API/SSE
dùng chung origin `https://localhost`. Gateway phục vụ ở
`https://gateway.localhost`, trên hostname riêng để cô lập nội dung của website
được chuyển tiếp khỏi phiên quản trị. PostgreSQL, Detection Engine, API và
container dashboard chỉ dùng mạng Docker. Web App sử dụng tài khoản PostgreSQL
không có quyền quản trị. Schema được áp dụng trước khi Web App khởi động.
Các migration nạp và dọn dữ liệu lab được chạy riêng theo nhu cầu.

## Khởi chạy trên Windows

Dùng Docker Desktop với Linux containers, Docker Compose v2 và Node.js 24.
Chạy từ thư mục gốc của repo trong PowerShell.

```powershell
node scripts/setup/prepare-docker.cjs
docker compose config --quiet
docker compose up -d --build --wait
docker compose ps
```

Script khởi tạo tạo các khóa ngẫu nhiên dưới `config/secrets/` và giữ nguyên
các file đã có. PostgreSQL chỉ áp dụng mật khẩu khởi tạo cho volume mới. Khi
dùng lại volume cũ, đặt mật khẩu **hiện tại** của chủ DB vào
`config/secrets/database_password` trước khi chạy migration. Nếu đã có agent
được mã hóa, giữ nguyên vault key trước đó hoặc đăng ký lại khóa agent theo
quy trình quản trị. Sao lưu volume PostgreSQL và khóa vault riêng.

Nếu trình duyệt báo CA nội bộ chưa được tin cậy, xuất **chứng chỉ CA công khai**
từ chính container Caddy, rồi cài vào kho Root của người dùng hiện tại.

```powershell
docker compose cp edge:/data/caddy/pki/authorities/local/root.crt ./config/secrets/caddy-root.crt
Import-Certificate -FilePath ./config/secrets/caddy-root.crt -CertStoreLocation Cert:\CurrentUser\Root
```

Không phân phối private key của CA. Không dùng `--insecure` để nghiệm thu HTTPS.

Tạo quản trị viên đầu tiên với mật khẩu dài ít nhất 14 ký tự và tối đa 72 byte
UTF-8. Lệnh đưa mật khẩu vào stdin, không đưa vào dòng lệnh hoặc log.

```powershell
$sgAdminPassword = Read-Host 'Mật khẩu admin mới' -AsSecureString
[System.Net.NetworkCredential]::new('', $sgAdminPassword).Password |
  docker compose exec -T web-app npm run bootstrap:admin -- --password-stdin
Remove-Variable sgAdminPassword
```

Nếu chạy Windows PowerShell 5.1, dùng mật khẩu ASCII ngẫu nhiên để tránh chuyển
mã của pipeline. Mở [dashboard](https://localhost) và đăng nhập bằng tài khoản
`admin`. Mặc định dashboard chỉ ghi nhận website sau khi quản trị viên đăng ký.

## Kiểm tra kết nối và quyền truy cập

```powershell
docker compose ps
curl.exe -I https://localhost/
curl.exe -s -o NUL -w '%{http_code}' https://localhost/api/logs
curl.exe -s -o NUL -w '%{http_code}' https://localhost/api/alerts/stream
```

Hai lệnh cuối phải trả `401` khi chưa đăng nhập. Sau khi đăng nhập, kiểm tra
trang log, cảnh báo, trạng thái SSE và Gateway. Chỉ container `edge` được có
cổng publish. Trong dashboard, dùng chế độ `MONITOR_ONLY` khi mới đăng ký
website rồi xem lại dữ liệu trước khi bật chặn.

## Dùng tên miền

Đặt `DASHBOARD_HOST` và `GATEWAY_PUBLIC_HOST` thành hai hostname DNS khác nhau.
Đặt `HTTPS_BIND_ADDRESS` thành địa chỉ giao diện cần phục vụ. Với chứng chỉ
công khai, DNS phải trỏ về máy Caddy và TCP 443 phải tới được Caddy để thực hiện
TLS-ALPN-01. Bản Compose này không công bố cổng 80. Có thể giới hạn quyền truy
cập dashboard theo VPN hoặc firewall khi triển khai. Cất giữ và sao lưu volume
`caddy_data` để duy trì chứng chỉ giữa các lần khởi động.

Để đổi khóa chung Gateway, cập nhật `config/secrets/gateway_shared_secret` rồi
tạo lại cả Web App và Gateway cùng nhau. Giữ nguyên khóa vault khi chỉ xoay
khóa Gateway.
