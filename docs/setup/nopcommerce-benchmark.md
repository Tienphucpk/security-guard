# Website nopCommerce cho thực nghiệm Gateway

Cấu hình bổ sung dùng image nopCommerce 4.90.8, PostgreSQL riêng và hai mạng
Docker nội bộ. Caddy vẫn công bố duy nhất `127.0.0.1:443/tcp`. Gateway chỉ
chuyển hostname `nopcommerce.localhost` đến upstream đã đăng ký cố định.
Chính sách benchmark là `MONITOR_ONLY`.

## Khởi động trên Windows

Dùng PowerShell của tài khoản đang mở Docker Desktop.

```powershell
Set-Location -LiteralPath 'D:\BM&ATTT\security-guard'
node scripts/setup/prepare-docker.cjs --nopcommerce
docker compose -f docker-compose.yml -f docker-compose.nopcommerce.yml config --quiet
docker compose -f docker-compose.yml -f docker-compose.nopcommerce.yml up -d --build --wait
```

## Thiết lập website lần đầu

Mở [nopCommerce](https://nopcommerce.localhost/). Caddy dùng CA đã cài
trước đó. Form cài đặt đi qua Caddy trực tiếp để mật khẩu cài đặt không vào
luồng telemetry. Request tìm kiếm đi qua Gateway. Trình cài đặt yêu cầu:

- Chọn database **PostgreSQL**, tên máy chủ `nopcommerce-database`, database
  `nopcommerce`, người dùng `nopcommerce`.
- Mật khẩu database nằm trong `config/secrets/nopcommerce_database_password`.
  Đọc ở máy bạn và điền vào biểu mẫu. Giữ giá trị này ngoài chat và báo cáo.
- Database đã được tạo sẵn. Giữ tùy chọn tạo database ở trạng thái tắt,
  bật **Create sample data** và tự đặt mật khẩu admin riêng cho cửa hàng.
- Sau khi cài, đợi trang chủ cửa hàng tải thành công.

## Kiểm thử một request có ghi điểm

```powershell
node scripts/benchmark/verify-nopcommerce.cjs
```

Script kiểm tra các dịch vụ chính và cổng công bố, gửi một yêu cầu tìm kiếm
sản phẩm qua HTTPS, rồi tìm đúng hồ sơ chấm điểm bằng `X-Request-Id`. Kết quả
gồm mã HTTP, trạng thái giám sát, luật khớp, điểm ML, điểm rủi ro và quyết định.
Bạn cũng có thể tìm request ID trong [dashboard](https://localhost/) ở mục
**Phòng thủ thích ứng**, chọn website **nopCommerce Benchmark**.

## Demo dòng thời gian theo phiên

Sau khi build lại stack với hai file Compose, chạy từ thư mục repo:

```powershell
node scripts/benchmark/verify-nopcommerce-sessions.cjs
```

Script phát hai phiên độc lập qua Gateway HTTPS. Phiên bình thường tìm kiếm
một lần rồi mở sản phẩm mẫu. Phiên bất thường tổng hợp luân phiên hai từ khóa bốn lần
trong cùng cửa sổ 45 giây rồi mở sản phẩm. Tất cả các request đều là GET
và phải trả HTTP 200. Gateway ghi `MONITOR` cho lượt xem sản phẩm của
phiên bất thường và tiếp tục phục vụ request.

Mở dashboard, vào **Phòng thủ thích ứng**, rồi chọn mã phiên từ kết quả
script trong mục **Phiên tìm kiếm và xem sản phẩm trên nopCommerce**.
Dòng thời gian hiển thị từng bước, quyết định và lý do cảnh báo. Dòng bằng chứng giải thích mẫu lặp được xác nhận trong cửa sổ 45 giây.

## Benchmark A/B/C theo phiên

Dùng cửa sổ đo riêng cho benchmark vì script khởi động lại dịch vụ chấm
điểm và web-app giữa các block. Khi kết thúc, script khôi phục cấu hình
ML và cảnh báo theo phiên đã đọc lúc bắt đầu.

```powershell
node scripts/benchmark/run-nopcommerce-session-abc.cjs
```

- **A** dùng luật với ML tắt. **B** thêm Isolation Forest ở chế độ
  `shadow`. **C** giữ cấu hình của B và bật cảnh báo dựa trên chuỗi tìm
  kiếm rồi xem sản phẩm. Cả ba cấu hình đều ghi bằng chứng theo phiên.
- Mỗi cấu hình phát cùng 16 phiên tổng hợp đã gán nhãn, chia thành hai
  nhóm theo thứ tự A/B/C rồi C/B/A. Phiên bất thường lặp một từ khóa
  hoặc luân phiên hai từ khóa theo mẫu cố định. Nhóm bình thường có cả
  phiên đối chiếu, tinh chỉnh từ khóa trước khi chọn sản phẩm.
- Một phiên tính là có cảnh báo khi PostgreSQL lưu ít nhất một quyết
  định `MONITOR` cho phiên đó. p95 phía client đo từ lúc gửi request
  đến khi đọc xong phản hồi HTTPS. p95 chấm điểm trong báo cáo đo bộ
  chấm điểm request. Lớp ngữ cảnh cập nhật bằng chứng sau phản hồi
  upstream, nên chỉ số chấm điểm không gồm phần cập nhật này.
- Script xuất JSON có bản ghi từng request, quyết định và SHA-256 của
  tập dữ liệu. Kết quả đo trên dữ liệu tổng hợp của luồng danh mục
  sản phẩm trên môi trường Docker cục bộ.


## So sánh hai mô hình ngữ cảnh

```powershell
Set-Location -LiteralPath 'D:\BM&ATTT\security-guard'
node scripts/benchmark/run-nopcommerce-session-abc.cjs '.\reports\benchmark\context-v2.json' --context
node scripts/benchmark/run-nopcommerce-session-abc.cjs '.\reports\benchmark\context-challenge.json' --context-challenge
```

Hai cấu hình chạy lại cùng các phiên có nhãn qua HTTPS, dùng chung
Isolation Forest ở chế độ `shadow` và thứ tự count/sequence rồi
sequence/count. Mỗi block khởi động lại bộ chấm điểm để bộ đếm lưu
lượng theo IP bắt đầu từ đầu. Script kiểm tra bằng chứng để phát hiện
nếu luật lưu lượng xen vào phép đo. `count` áp dụng ngưỡng 4 lượt tìm kiếm trong 45 giây
trước khi xem sản phẩm. `sequence` kiểm tra ba mẫu trong
cùng cửa sổ:

- Cùng một từ khóa xuất hiện ít nhất ba lượt liên tiếp trước khi mở sản phẩm.
- Hai từ khóa khác nhau luân phiên ít nhất bốn lượt liên tiếp trước khi mở sản phẩm.
- Ba chu kỳ liên tiếp tìm cùng một từ khóa rồi mở sản phẩm.

Gateway chuẩn hóa chữ hoa/thường và khoảng trắng, rồi tạo mã HMAC riêng
theo phiên để so sánh từ khóa. Dashboard nhận loại mẫu và lý do cảnh
báo. Lệnh `--context` chạy tập 16 phiên đã dùng cho A/B/C.
Lệnh `--context-challenge` chạy thêm 8 ca tổng hợp có lượt tải lại thủ
công, từ khóa khác kiểu chữ và chuỗi có bước xen giữa. Cả hai lệnh
khôi phục cấu hình chạy ban đầu sau khi đo.

## So sánh ngữ cảnh có nhịp thao tác

Chế độ `timed` bổ sung nhịp thao tác cho nhánh nhận diện từ
khóa lặp. Trước khi xem sản phẩm, nhánh này cần ít nhất ba lượt tìm cùng
từ khóa, cho phép một bước xen giữa là tìm từ khóa khác hoặc xem sản phẩm.
Khoảng cách giữa hai thao tác liền kề tối đa 1.450 ms, chênh lệch giữa
khoảng dài nhất và ngắn nhất tối đa 650 ms, và sản phẩm phải được mở
trong 2.400 ms sau lượt tìm cuối. Các mốc lấy từ hồ sơ request do hệ
thống ghi nhận. Hai mẫu luân phiên từ khóa và lặp chu kỳ tìm kiếm rồi
xem sản phẩm vẫn có hiệu lực trong cửa sổ 45 giây.

```powershell
node scripts/benchmark/run-nopcommerce-session-abc.cjs '.\reports\benchmark\context-timing.json' --context-timing
```

Chế độ này so sánh `sequence` với `timed` qua Gateway và dùng cùng một
tập mới gồm 16 phiên có nhãn. Mỗi cấu hình phát đúng thứ tự thao tác và
thời gian chờ đã định cho từng phiên. Thời gian chờ không tính vào p95
phản hồi HTTPS. Cả hai cùng dùng Isolation Forest ở chế độ `shadow`.
Tập tổng hợp có cả thao tác thủ công nhanh và chuỗi tự động chậm để
kiểm tra các trường hợp hai hành vi có thể trùng dấu hiệu.

## So sánh ngữ cảnh dựa trên quá trình xem sản phẩm

Chế độ `progress` là mặc định. Gateway gắn mã sản phẩm chỉ sau khi xác
nhận trang chi tiết trả HTTP 200. Mã HMAC chỉ dùng trong cùng phiên và
được loại khỏi API bằng chứng. Dashboard hiển thị mẫu và lý do cảnh báo.

- Mô hình xét các lượt tìm giữa hai lần xem sản phẩm. Một chuỗi quay
  lại phải có cùng từ khóa chiếm đa số và cùng sản phẩm qua ít nhất
  ba lượt xem liên tiếp, hoặc hai lượt xem với tổng ít nhất bốn lượt
  tìm từ khóa đó. Một lần đổi sản phẩm kết thúc chuỗi đang xét.
- Một đợt tìm cùng từ khóa ít nhất năm lần trước khi mở sản phẩm vẫn
  có thể tạo cảnh báo dù các bước cách nhau lâu. Mẫu hai từ khóa luân
  phiên ít nhất bốn lượt vẫn hoạt động.
- Cửa sổ bằng chứng là 45 giây. Số lần tìm lại nhanh đơn lẻ và khoảng
  nghỉ dài chưa đủ để suy ra ý định của người dùng.

```powershell
node scripts/benchmark/run-nopcommerce-session-abc.cjs '.\reports\benchmark\context-progress.json' --context-progress
```

Lệnh so sánh `timed` với `progress` trên 16 phiên tổng hợp thuộc ba trang
sản phẩm. Cả hai biến thể chạy cùng các bước và thời gian chờ, qua
Gateway HTTPS ở chế độ `MONITOR_ONLY` và cùng Isolation Forest `shadow`.
Tập thử có ba cặp giống nhau về chuỗi thao tác và thời gian chờ dự kiến
nhưng khác nhãn do mục đích mô phỏng khác nhau. Tính recall và tỷ lệ
cảnh báo nhầm theo phiên. p95 đo phản hồi HTTP đầy đủ, bỏ qua thời gian
chờ giữa các bước.

