# Ablation mô hình lai trên HTTP log tổng hợp

Kết quả cho thấy ML **cải thiện xếp hạng rủi ro** và thêm cảnh báo đúng khi
ngưỡng cảnh báo được hiệu chỉnh ngoài tập test. Ở ngưỡng đang dùng trong phần
mềm, thêm ML chưa làm đổi quyết định cảnh báo hoặc chặn trên bộ dữ liệu này.

| Chỉ số trên tập test | Luật + chuẩn hóa | Luật + chuẩn hóa + Isolation Forest |
| --- | ---: | ---: |
| Average precision của điểm rủi ro | 90,88% | 96,63% |
| Recall cảnh báo ở ngưỡng hiện hành | 88,77% (324/365) | 88,77% (324/365) |
| Recall chặn ở ngưỡng hiện hành | 86,85% (317/365) | 86,85% (317/365) |
| Recall cảnh báo ở ngưỡng hiệu chỉnh trên validation | 64,93% (237/365) | 67,67% (247/365) |
| Cảnh báo nhầm ở cả hai cách đặt ngưỡng | 0/1.573 | 0/1.573 |
| Chặn nhầm ở ngưỡng hiện hành | 0/1.573 | 0/1.573 |

Mức tăng 10 cảnh báo đúng ở ngưỡng hiệu chỉnh đến từ một fold, thuộc nhóm
path traversal. Kết quả này hỗ trợ dùng ML để ưu tiên điều tra trên bộ mẫu đã
đo. Tỷ lệ chặn là kết quả phát lại bộ chấm điểm, chưa phải phép đo Gateway
qua mạng. Các request tổng hợp trong cùng nhóm có thể tương quan. FPR quan
sát bằng 0 trên dữ liệu này chưa xác lập FPR khi triển khai thực tế.

## Phương pháp và tái lập

- Gộp 2.000 bản ghi tổng hợp từ ba tệp đã có. Loại 62 bản ghi thuộc nhóm có
  cùng phương thức và URL sau chuẩn hóa nhưng khác nhãn hoặc họ tấn công.
  Báo cáo công bố riêng số bị loại. Tập còn lại có 1.573 mẫu lành tính và 365
  mẫu tấn công.
- Mỗi fold giữ lại một họ tấn công để test, một họ khác để hiệu chỉnh, và
  phân nhóm lưu lượng lành tính theo mẫu đường dẫn. Mỗi bản ghi hợp lệ được
  đưa vào test một lần. Script dừng nếu phát hiện trùng phương thức và URL
  sau chuẩn hóa giữa các phân vùng trong một fold.
- Huấn luyện Isolation Forest mới trên tập lành tính của fold. Ngưỡng dị
  thường dùng phân vị 5% của mẫu lành tính validation. Dùng cùng luật, hàm
  chuẩn hóa và bộ chấm điểm JavaScript cho hai nhánh. Nhánh đối chứng bỏ tín
  hiệu ML. Thử nghiệm hiệu chỉnh ngưỡng **cảnh báo** dùng cùng ngân sách
  FPR 1% trên validation cho từng nhánh. Các ngưỡng này không được áp dụng
  vào cấu hình chạy web.
- Tập dữ liệu này chưa đại diện cho website độc lập. Để kiểm tra khả năng
  tổng quát hóa, cần lặp lại giao thức trên dữ liệu các website được giữ lại
  hoàn toàn và thêm phép đo end-to-end qua Gateway.

Chạy từ thư mục gốc với Node.js và môi trường Python có scikit-learn 1.8.0.

```powershell
python scripts/benchmark/run-benchmark.py --output reports/benchmark/adaptive-ablation-v2.json
```

[Tệp kết quả JSON](../../reports/benchmark/adaptive-ablation-v2.json) có hash
của dữ liệu, phiên bản thư viện, ngưỡng và ma trận nhầm lẫn theo từng fold.
Các báo cáo benchmark cũ được giữ làm mốc lịch sử.
