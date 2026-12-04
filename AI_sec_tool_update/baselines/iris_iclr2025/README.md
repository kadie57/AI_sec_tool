# Đối chiếu cấu hình và số liệu IRIS ICLR 2025

Môi trường tách riêng tại `runs/iris-iclr2025/v1` dùng mã IRIS commit
`67140e84e6a01da2b44803a6208be2ea7bd4bd51` và metadata CWE-Bench-Java
commit `698fb7248ae30cb7f7782d59c841f05ad70ea9cc` theo gitlink của IRIS v1.
Bài báo ghi CodeQL **2.15.3** cho baseline. Tác giả phân phối gói vá
`codeql-0.8.3-patched` để chạy IRIS v1. Binary trong gói vá thực tế báo
**2.15.5**, còn phiên bản query pack Java là **0.8.3**.
[Mã IRIS v1](https://github.com/iris-sast/iris/tree/67140e84e6a01da2b44803a6208be2ea7bd4bd51) ·
[Bản CodeQL vá](https://github.com/iris-sast/iris/releases/tag/codeql-0.8.3-patched) ·
[CodeQL 2.15.3 chính thức](https://github.com/github/codeql-cli-binaries/releases/tag/v2.15.3) ·
[CWE-Bench-Java](https://github.com/iris-sast/cwe-bench-java/tree/698fb7248ae30cb7f7782d59c841f05ad70ea9cc)

Mục 5.1 và `src/models/gpt.py` xác nhận cấu hình `--llm gpt-4` dùng
`gpt-4-0125-preview`. OpenAI đã ngừng cung cấp snapshot qua API ngày
26/03/2026. Phần GPT-4 của thực nghiệm gốc cần snapshot đó hoặc phản hồi
gốc của từng lượt để phát lại. Các CSV công khai chứa kết quả tổng hợp
theo CVE.
[Bài báo ICLR 2025](https://proceedings.iclr.cc/paper_files/paper/2025/file/582d4e27fa24168f3af1f4582655034b-Paper-Conference.pdf#page=7) ·
[Thông báo OpenAI](https://developers.openai.com/api/docs/deprecations#past-deprecations)

## Kiểm tra CodeQL cục bộ

CLI chuẩn và kho truy vấn ở tag `codeql-cli/v2.15.3` nằm trong
`runs/iris-iclr2025/codeql-2.15.3`. Gói vá của IRIS nằm trong
`runs/iris-iclr2025/v1/codeql`. Các tệp `codeql-stock-version.json` và
`codeql-version.json` ghi định danh binary đọc từ chính chương trình.

Trên tệp Java kiểm tra, database tạo bằng 2.15.5 mới hơn schema của
query pack Java 0.8.3. CLI 2.15.3 và gói vá đều chạy xong hai truy vấn Path
Traversal và Command Injection với database do CLI 2.15.3 tạo. Cả hai báo
0 cảnh báo trên lớp Java kiểm tra. Log và SARIF của phép thử nằm trong
`runs/iris-iclr2025/codeql-smoke`.

## Kiểm tra số liệu công bố

Chạy từ `AI_sec_tool_update/`.

```bash
python3 -m baselines.iris_iclr2025.audit runs/iris-iclr2025/v1 \
  --out runs/iris-iclr2025/published-results-audit.json
```

Script đếm trường `Recall` vốn là cờ phát hiện theo CVE của tác giả
và đối chiếu từng dòng bằng cặp CWE và CVE. Kết quả lưu hash nguồn và
chi tiết các dòng nằm ngoài metadata đã khóa.

| Nguồn và đơn vị đếm | CodeQL | IRIS + GPT-4 |
|---|---:|---:|
| Bảng 2 trong bài báo | 27/120 | 55/120 |
| Đếm cờ phát hiện trên toàn bộ CSV công bố | 27/121 | 55/121 |
| Ghép các dòng CSV với 120 cặp CWE và CVE trong metadata | 27/120 | 54/120 |

Hai CSV đều có thêm cặp `CWE-094, CVE-2021-21345`. Metadata chỉ ghi CVE
này ở CWE-078. Dòng CWE-094 có cờ phát hiện bằng 1 với IRIS + GPT-4 và 0
với CodeQL. Số liệu trích dẫn dùng đúng mẫu số của nguồn tương ứng.
[Bảng 2](https://proceedings.iclr.cc/paper_files/paper/2025/file/582d4e27fa24168f3af1f4582655034b-Paper-Conference.pdf#page=8) ·
[Các CSV gốc](https://github.com/iris-sast/iris/tree/67140e84e6a01da2b44803a6208be2ea7bd4bd51/results)
