# Đối chứng CodeQL và IRIS trên OWASP BenchmarkJava

Cả hai đối chứng dùng bộ OWASP đã chốt tại `runs/owasp-final-holdout60-20261204`.
Chế độ `--smoke` lấy một ca dương và một ca âm đầu tiên theo danh sách đã lưu
cho mỗi CWE. Chế độ đầy đủ dùng cả 60 mẫu. Mã Java được đối chiếu SHA-256,
biên dịch cùng thư viện đã khóa và các helper từ đúng commit BenchmarkJava.
Cơ sở dữ liệu Java dùng chung cho hai phương pháp.

- **CodeQL độc lập** chạy ba truy vấn chính thức
  `java/sql-injection`, `java/path-injection` và `java/command-line-injection`
  với CodeQL 2.23.2 và bộ truy vấn Java 1.8.1.
- **IRIS v2** dùng commit `3a12f45750f58135bcc58c7fdf4c20786b600e31`.
  Bản sao phục vụ thực nghiệm lấy từ Git của `~/iris`. IRIS trích xuất ứng
  viên, dùng Qwen 14B qua Ollama cục bộ để suy luận đặc tả, chạy truy vấn đã
  đóng gói và dùng bộ lọc ngữ cảnh của upstream. Tập OWASP được chấm bằng nhãn
  tham chiếu của OWASP sau khi có SARIF. Luồng SQL thuộc triển khai v2.
  Số liệu công bố tại ICLR 2025 dùng IRIS v1 và bộ CWE-Bench-Java.

Các lệnh chạy từ `AI_sec_tool_update/`. Đổi thư mục `--out` nếu tạo lượt mới.

```bash
baseline_run=runs/owasp-baselines/full
python3 -m baselines.owasp.run prepare --out "$baseline_run"
python3 -m baselines.owasp.run codeql --out "$baseline_run"
python3 -m baselines.owasp.iris stage --out "$baseline_run"
python3 -m baselines.owasp.iris extract --out "$baseline_run"
```

Chạy lần lượt trên Ollama sau khi lượt thẩm định chính đã xong.

```bash
baseline_run=runs/owasp-baselines/full
for baseline_cwe in 22 78 89; do
    python3 -m baselines.owasp.iris review --out "$baseline_run" --cwe "$baseline_cwe" || break
done
```

CodeQL được đặt tại `runs/owasp-baselines/tools/codeql/codeql` và môi trường
Python của IRIS tại `runs/owasp-baselines/tools/iris-venv`. Có thể chỉ định
đường dẫn khác bằng `--codeql` và `--python`. IRIS kết nối Ollama cục bộ
tại `127.0.0.1:11434` với model `qwen2.5-coder:14b-instruct-q4_K_M`.
[CodeQL 2.23.2](https://github.com/github/codeql-action/releases/tag/codeql-bundle-v2.23.2) ·
[Mã IRIS v2](https://github.com/iris-sast/iris/tree/3a12f45750f58135bcc58c7fdf4c20786b600e31)

`sonarqube-score.json`, `codeql-score.json` và `iris-<CWE>-score.json`
đếm TP, FP, TN và FN **theo mẫu và CWE**. Một mẫu được tính là có phát hiện nếu
ít nhất một kết quả trỏ tới tệp mẫu và đúng CWE. Các cảnh báo trùng trên
cùng mẫu vẫn có trong SARIF hoặc báo cáo gốc. Kết quả từ helper hoặc khác bố
trí của bộ mẫu được lưu ngoài phạm vi chấm.

Để so sánh công bằng trong khóa luận, dùng các bảng này cho phép đo phát hiện
trên toàn bộ tập. Phép đo chất lượng thẩm định của pipeline chính có mẫu số
riêng gồm các cảnh báo từ SonarQube. Khi báo cáo hiệu quả toàn luồng, ghi rõ
cách xử lý các ca `UNKNOWN` và lỗi, cùng phần mềm, commit và truy vấn đã chạy.
