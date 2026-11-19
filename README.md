# DLP Agent cục bộ: bảo vệ dữ liệu cá nhân và phát hiện hành vi rủi ro

Đồ án tốt nghiệp: AI Agent chạy hoàn toàn trên máy, quét dữ liệu cá nhân (CCCD, số điện
thoại, thẻ, email...) và phát hiện hành vi rủi ro (sao chép hàng loạt ra USB, nén dữ liệu
nhạy cảm, tiến trình lạ đọc hàng loạt tệp, đổi đuôi tệp, nghi mã độc tống tiền...).
Dữ liệu không rời khỏi máy; LLM chạy cục bộ qua Ollama.

> Đây là **bản khởi đầu chạy được đầu-cuối**. Phần "Giới hạn hiện tại" và "Lộ trình" bên
> dưới nói rõ những gì còn phải làm để thành đồ án hoàn chỉnh.

## Kiến trúc (agent: quan sát → suy luận → hành động)

```
 Cảm biến (sensors)            Làm giàu              Phát hiện              Agent / LLM            Hành động
 ───────────────────      ─────────────────     ─────────────────      ───────────────────    ─────────────────
 file_watcher (watchdog)  pipeline.enrich:      risk_engine:           agent.handle_alert:    thông báo desktop
 usb_monitor (psutil)  →  đọc nội dung tệp  →   luật có trạng thái  →  chấm lại điểm (±15)  →  đề xuất cách ly /
 process_monitor (psutil) detectors.scan_text   (cửa sổ thời gian)     giải thích tiếng Việt   kết thúc tiến trình
                          (regex + checksum)                           (Ollama, tùy chọn)     (CHỜ NGƯỜI DÙNG DUYỆT)
                                         └────────── SQLite (events, alerts, actions) ──────────┘
                                                              ↑
                                              Dashboard Streamlit (localhost)
```

Nguyên tắc thiết kế:
- **Luật là lõi phát hiện**, xác định và đo lường được. **LLM chỉ giải thích** và chỉnh điểm
  tối đa ±15, hành động đề xuất phải nằm trong danh sách trắng. Nếu Ollama không chạy, agent vẫn hoạt động.
- **Không lưu giá trị gốc** của dữ liệu cá nhân, chỉ lưu số lượng và bản đã che (`***678`).
- **Hành động nguy hiểm cần người dùng duyệt** trên dashboard (cách ly tệp, kết thúc tiến trình).
- Tách agent nền và dashboard, giao tiếp qua SQLite, nên đo hiệu năng agent riêng được.

## Cấu trúc thư mục

| Đường dẫn | Vai trò |
|---|---|
| `agent/detectors.py` | Phát hiện PII: CCCD (kiểm tra mã tỉnh, thế kỷ, năm sinh), điện thoại VN, thẻ (Luhn + đầu số), CMND/MST/STK (theo ngữ cảnh), email, mật khẩu/khóa |
| `agent/file_extractor.py` | Đọc txt/csv/json, docx, xlsx, pdf (có lớp chữ), zip (cả tệp bị đổi đuôi, nhận diện theo nội dung) |
| `agent/risk_engine.py` | 9 luật R01–R09 có cửa sổ thời gian, cooldown chống spam cảnh báo |
| `agent/llm.py` | Gọi Ollama (JSON có cấu trúc), kẹp điểm, lọc hành động ngoài danh sách |
| `agent/agent.py` | Vòng lặp chính, debounce, chờ tệp ghi xong, ghi DB, thông báo; heartbeat và quét tiến trình chạy ở luồng riêng |
| `agent/actions.py` | Thông báo, cách ly/khôi phục/liệt kê tệp cách ly, kết thúc tiến trình (có bảo vệ tiến trình hệ thống) |
| `agent/sensors/` | Theo dõi tệp, USB, tiến trình + kết nối mạng ngoài |
| `dashboard/app.py` | Tổng quan, cảnh báo (duyệt hành động), nhật ký sự kiện, tệp cách ly (khôi phục), sửa cấu hình |
| `eval/` | Dữ liệu giả, đánh giá bộ phát hiện, kịch bản mô phỏng, so sánh chỉ luật với luật + LLM, tạo thư mục demo |
| `tests/` | 24 kiểm thử (đơn vị + đầu-cuối + LLM giả lập + đọc PDF) |
| `docs/GOI_Y_BAO_CAO.md` | Gợi ý nội dung báo cáo: MITRE ATT&CK, pháp lý, mô hình mối đe dọa, kế hoạch đánh giá |

## Cài đặt và chạy (Windows)

1. Cài Python 3.11+ (nhớ chọn *Add to PATH*) và [Ollama](https://ollama.com).
2. `ollama pull qwen3.5:4b` (máy yếu) hoặc `qwen3.5:9b` (GPU 8 GB). Đổi tên model trong `config.json`.
3. `install.bat`, sau đó `python run_agent.py --check` để kiểm tra môi trường.
4. Cửa sổ 1: `run_agent.bat` (thêm `--no-llm` để chỉ dùng luật).
   Cửa sổ 2: `run_dashboard.bat`, mở http://127.0.0.1:8501.
5. Chạy ngầm khi đăng nhập: `scripts\windows_autostart.bat`.

Chạy thử an toàn với dữ liệu giả:

```
python -m eval.make_sample_data          # tạo data/sandbox
# sửa "watch_dirs" trong config.json thành ["data/sandbox"], rồi chạy agent
# thử: copy khach_hang.csv, nén zip, đổi đuôi .csv -> .dat, cắm USB và chép tệp
```

Kiểm thử và đánh giá:

```
python -m unittest discover -s tests -t .
python -m eval.evaluate_detector         # -> data/eval/detector_report.md
python -m eval.run_scenarios             # -> data/eval/scenario_report.md
python -m eval.compare_llm --model qwen3.5:4b --runs 3   # cần Ollama -> data/eval/llm_compare_report.md
```

## Các luật hiện có

| Luật | Hành vi | Hành động đề xuất |
|---|---|---|
| R01 | Tệp mới chứa rất nhiều PII | thông báo |
| R02 | Ghi tệp chứa PII ra USB | hỏi người dùng |
| R03 | Chép hàng loạt (≥10 tệp/60 giây) ra USB | hỏi người dùng |
| R04 | Tạo/ghi tệp nén chứa PII hoặc ngay sau khi truy cập nhiều tệp nhạy cảm | cách ly |
| R05 | Tiến trình lạ mở ≥15 tệp trong 30 giây | kết thúc tiến trình |
| R06 | Đổi đuôi tệp nhạy cảm sang `.dat/.tmp/.jpg...` | cách ly |
| R07 | ≥10 tệp đổi sang cùng một đuôi lạ (giống mã hóa tống tiền) | hỏi người dùng |
| R08 | Xóa ≥20 tệp trong 30 giây | hỏi người dùng |
| R09 | Tiến trình lạ vừa mở tệp vừa có kết nối mạng ra ngoài | kết thúc tiến trình |

Ánh xạ MITRE ATT&CK gợi ý để viết cơ sở lý thuyết: R03/R04/R09 ~ Collection/Exfiltration
(T1560 Archive Collected Data, T1052 Exfiltration Over Physical Medium, T1041 Exfiltration Over
C2 Channel), R07 ~ Impact (T1486 Data Encrypted for Impact), R06 ~ Defense Evasion
(T1036 Masquerading). Hãy đối chiếu lại trên trang MITRE trước khi trích dẫn.

## Giới hạn hiện tại (nói thật với hội đồng)

- Hai bộ đánh giá trong `eval/` dùng **dữ liệu và kịch bản do chính mình sinh**, nên điểm cao
  chỉ chứng minh pipeline đúng thiết kế, chưa đại diện thực tế. Cần: thử trên máy ảo với
  hành vi thật, tập tài liệu thật đã ẩn danh, và kịch bản do người khác viết.
- Tên tiến trình và danh sách `trusted_processes` mới theo kiểu Windows phổ biến, cần hiệu chỉnh.
- `process_monitor` dựa trên `psutil.open_files()`: chỉ thấy tệp đang mở tại thời điểm quét
  (10 giây/lần), có thể bỏ sót tiến trình ngắn; nhiều tiến trình cần quyền Admin mới đọc được.
- Chưa có nhận diện tên/địa chỉ (NER), chưa OCR (PDF scan và ảnh không quét được), chưa theo dõi clipboard.
- `trusted_processes` có trình duyệt: tải dữ liệu lên web qua trình duyệt là điểm mù hiện tại.
- Chưa đo hiệu năng (CPU/RAM khi chạy nền); đã có `eval/compare_llm.py` nhưng chưa chạy với model thật.
- Hàng đợi sự kiện đầy (20000) thì bỏ sự kiện mới mà không báo; agent chạy cùng quyền người dùng nên mã độc cùng quyền có thể tắt agent hoặc sửa DB.
- Bảng mã tỉnh CCCD là danh sách gần đúng, cần đối chiếu quy định hiện hành.
- Mã chưa được kiểm thử trên Windows thật (kiểm thử đã chạy trên Linux).

## Lộ trình gợi ý (8 tuần)

1. Tuần 1: chạy được bản này trên Windows, sửa lỗi môi trường, chốt 5 kịch bản rủi ro.
2. Tuần 2: viết cơ sở lý thuyết (DLP, UEBA, MITRE ATT&CK, Luật Bảo vệ dữ liệu cá nhân 91/2025/QH15 và Nghị định 356/2025/NĐ-CP) và bảng yêu cầu.
3. Tuần 3: hoàn thiện cảm biến thật trên Windows, thử USB thật; cân nhắc Sysmon/ETW cho tiến trình.
4. Tuần 4: thêm NER tiếng Việt (Presidio/PhoBERT) và quét PDF; Isolation Forest cho bất thường.
5. Tuần 5: nâng agent: tool-calling thật với Qwen, vòng lặp hỏi-xác nhận; thêm khôi phục tệp trên dashboard.
6. Tuần 6: bộ dữ liệu đánh giá lớn hơn, so sánh "chỉ luật" với "luật + LLM", so sánh 2-3 model.
7. Tuần 7: đo hiệu năng, tối ưu, đóng gói `.exe` (PyInstaller).
8. Tuần 8: viết báo cáo, quay video demo, chuẩn bị trả lời hội đồng.
