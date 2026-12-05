# Tập đánh giá bổ sung Juliet Java 1.3

Tập này bổ sung cho 62 mẫu OWASP BenchmarkJava. Dữ liệu lấy từ [NIST SARD, bộ 111](https://samate.nist.gov/SARD/test-suites/111) và gồm 24 ca Juliet. Mỗi nhóm đánh giá có tám ca. Mỗi họ nguồn và API có một ca biến thể 01 trong một tệp và một ca biến thể 51 qua hai tệp.

| Nhóm đánh giá | Họ nguồn và API đã chọn | Ca | Điểm dương | Điểm âm |
|---|---|---:|---:|---:|
| SQL Injection (CWE-89) | `getParameter` và `getQueryString` với `prepareStatement`, cookie và thuộc tính JVM với `executeQuery` | 8 | 8 | 16 |
| Path Traversal (CWE-22) | Tham số Servlet và tệp thuộc tính ở CWE-23, chuỗi truy vấn Servlet và thuộc tính JVM ở CWE-36 | 8 | 8 | 8 |
| OS Command Injection (CWE-78) | Tham số, cookie, chuỗi truy vấn Servlet và biến môi trường | 8 | 8 | 8 |
| Tổng | | 24 | 24 | 32 |

Các họ ca được chốt theo ma trận nguồn, API và luồng, trước khi có kết quả quét hay suy luận. Các họ đã dùng trong những lượt Juliet phát triển và đối chứng trước được loại trừ. Hai biến thể Path Traversal giữ mã gốc trong dữ liệu và được quy về CWE-22 khi chấm. [CWE-23](https://cwe.mitre.org/data/definitions/23.html) · [CWE-36](https://cwe.mitre.org/data/definitions/36.html)

Một ca Juliet chứa cả mã dương và mã đối chứng âm. Nhãn được chốt ở điểm sử dụng đã định vị bằng đường dẫn và số dòng, dựa trên manifest và vai trò của nhánh gốc. Các mốc `File`, `exists` và `FileInputStream` liên quan đến cùng giá trị được ghép về một điểm tham chiếu. Nhãn gốc và fragment của NIST được lưu ngoài `src/`. Bản phân tích bỏ chú thích và đổi đồng bộ các tên phương thức lộ nhãn thành tên trung tính. Các thông báo chẩn đoán trong lớp hỗ trợ cũng dùng tên trung tính. Số dòng được giữ nguyên để đối chiếu với bản gốc.

## Chuẩn bị và thẩm định

Chạy từ thư mục gốc của dự án. Tập đã chuẩn bị nằm ở `runs/juliet-final-holdout24`. Để tạo lại từ tệp ZIP chính thức, chỉ định một thư mục đích mới.

```bash
PYTHONPATH=. python3 datasets/juliet/final-holdout24/prepare.py \
  /path/to/juliet-java-v1-3.zip runs/juliet-final-holdout24-copy
```

Trình chuẩn bị xác minh SHA-256 của ZIP, ghi mã băm trước và sau chuẩn hóa, rồi kiểm tra biên dịch Java 8. Thư mục kết quả chứa `src/`, thư viện servlet, `selection.json`, `reference_labels.csv` và `reference-fragments.xml`.

Dùng cùng máy chủ và Quality Profile SonarQube như lượt OWASP. CLI có thể lấy token từ `SONAR_TOKEN` hoặc nhận token qua lời nhắc trong terminal.

Trên giao diện web, chọn thư mục `runs/juliet-final-holdout24` hoặc thư mục `src` bên trong. Tùy chọn **Tự nhận diện** sẽ chọn cấu hình **Juliet Java 1.3**, nạp thư viện Servlet đã xác minh trên máy chủ và giới hạn lần quét ở `src/testcases`.

```bash
python3 demo_cli.py runs/juliet-final-holdout24 \
  --scan-sources src/testcases \
  --java-release 8 \
  --java-classpath runs/juliet-final-holdout24/lib/servlet-api.jar \
  --profile KhoaLuan-Java-SQLi \
  --out runs/juliet-final-holdout24-review
```

Chấm báo cáo đã lưu bằng nhãn bên ngoài quy trình suy luận.

```bash
python3 datasets/juliet/final-holdout24/score.py \
  runs/juliet-final-holdout24 runs/juliet-final-holdout24-review/report.json
```

Phép đo phát hiện dùng 56 điểm tham chiếu và gộp các cảnh báo trùng điểm. Phép đo thẩm định đếm từng cảnh báo khớp duy nhất theo tệp, nhóm CWE và vùng dòng. Cảnh báo không ghép được hoặc ghép nhiều điểm xuất hiện trong danh sách riêng để kiểm tra. Báo cáo Juliet dùng mẫu số riêng với OWASP.
