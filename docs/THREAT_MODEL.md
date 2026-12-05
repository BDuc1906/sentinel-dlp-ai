# Mô hình Đe dọa & Ranh giới Tin cậy (Threat Model — Sentinel DLP AI)

> Tài liệu phân tích bề mặt tấn công, ranh giới tin cậy (Trust Boundaries), biện pháp kiểm soát đã cài đặt và giới hạn ngoài phạm vi (Non-Goals) của hệ thống Sentinel DLP AI trên Windows.

## 1. Kiến trúc & Ranh giới Tin cậy (Trust Boundaries)

1. **TB1 — Tập tin người dùng & Thiết bị ngoài (USB) ↔ Cảm biến Agent (`Watchdog`, `psutil`)**
   - **Dữ liệu đi qua:** Đường dẫn tệp, nội dung trích xuất (`.txt`, `.csv`, `.json`, `.pdf`, `.docx`, `.xlsx`, v.v.), metadata tiến trình, sự kiện cắm USB.
   - **Rủi ro:** Tệp lỗi cấu trúc, tệp mã hóa/nén bom dung lượng (DoS / OOM), tệp giả mạo tên mở rộng, chứa chuỗi PII nhạy cảm hoặc chứa văn bản tấn công Prompt Injection.
   - **Kiểm soát:** Giới hạn dung lượng đọc (`max_file_mb`), xử lý an toàn qua `ExtractionResult` (`too_large`, `corrupted`, `encrypted`, `unsupported`), bộ nhớ đệm `(mtime_ns, size)` chống quét lặp, chính sách **Zero Raw PII Storage** (chỉ lưu loại và số lượng thực thể hoặc mẫu che giấu `mask()`, không lưu dữ liệu thô vào DB/log).

2. **TB2 — Cơ sở dữ liệu SQLite (`WAL`, Schema v3) ↔ Tiến trình nền Agent & Giao diện Desktop PySide6**
   - **Rủi ro:** Xung đột ghi đồng thời (`database is locked`), hỏng tệp DB khi tắt nguồn đột ngột, thao tác trùng lặp từ hàng đợi hành động (`actions`), thiếu liên kết giữa sự kiện (`events.id`) và cảnh báo (`alerts.event_id`).
   - **Kiểm soát:** SQLite chế độ `WAL` + `busy_timeout=5000` + `PRAGMA foreign_keys=ON`, `threading.RLock()` thống nhất, theo dõi toàn bộ connection để `close_all()` an toàn khi thoát, tự động chạy `integrity_check()`, khôi phục hành động `executing` bị kẹt (`recover_interrupted_actions`) và `recover_quarantine_vault()` khi khởi động lại Agent.

3. **TB3 — Dữ liệu sự cố / Prompt người dùng ↔ Local AI Agent & AI Harness (`Ollama` tại `127.0.0.1:11434`)**
   - **Rủi ro (OWASP LLM Top 10):** Prompt Injection gián tiếp qua tên file/tiêu đề cảnh báo, LLM gọi công cụ ngoài phạm vi, AI tự ý xóa tệp hoặc dừng tiến trình hệ thống quan trọng (hoặc chính Sentinel/DB nội bộ), rò rỉ Raw PII vào prompt/response/log.
   - **Kiểm soát bắt buộc ở Backend (`ai/harness/`):**
     - `InputValidator`: Phát hiện và chặn mẫu Prompt Injection, giới hạn độ dài prompt, chuẩn hóa tham số tool.
     - `ContextManager`: Cô lập dữ liệu từ DB/file trong thẻ `<untrusted_evidence source="...">`, giới hạn lịch sử hội thoại, che giấu PII trước khi gửi sang LLM.
     - `ToolRegistry` + `PolicyEngine`: Chỉ cho phép 7 công cụ Read-Only + 1 công cụ tạo đề xuất chờ duyệt `propose_response_action` (`pending` HITL).
     - `SafetyGuard`: Chặn tuyệt đối đề xuất lên tiến trình hệ thống (`PROTECTED`), PID của chính ứng dụng (`os.getpid()`), hoặc tệp nằm trong thư mục dữ liệu/Vault của Sentinel (dùng `Path.resolve()` qua `is_subpath()` để chống bypass đường dẫn ngắn 8.3 trên Windows).
     - `ExecutionController` & `OutputValidator`: Timeout/Retry/Cancel khi gọi tool hoặc Ollama, lọc lại Raw PII trong câu trả lời cuối và gắn cảnh báo nếu LLM tự nhận đã thực thi hành động phá hoại.
     - `HarnessAuditLogger`: Ghi toàn bộ yêu cầu, từ chối chính sách, lời gọi tool vào `audit_logs` (Zero Raw PII).

4. **TB4 — Kho Cách ly (`Quarantine Vault`) & Hành động can thiệp (HITL)**
   - **Rủi ro:** Người dùng phê duyệt nhầm, mất dữ liệu khi đang di chuyển sang Vault (hoặc khôi phục), sửa đổi trái phép tệp trong Vault, đường dẫn đích bị ghi đè.
   - **Kiểm soát:** Toàn bộ hành động can thiệp (`quarantine`, `block_process`) phải qua trạng thái `pending -> approved -> executing -> executed -> handled` có dấu vết `audit_logs`; tính **SHA-256 trước và sau di chuyển** (rollback tức thời nếu sai khác hash hoặc lỗi ghi metadata atomic `.meta.tmp`); tuyệt đối **không ghi đè** khi `restore_file` phát hiện tệp trùng tên ở đích.

5. **TB5 — Kênh Cập nhật Phần mềm (`Updater` qua GitHub Releases)**
   - **Rủi ro:** Tải nhầm gói giả mạo qua HTTP không mã hóa, hỏng gói tải về, cài đè khi Agent/DB đang mở, không có đường lui khi bản mới lỗi.
   - **Kiểm soát:** Chỉ chấp nhận URL `https://` hợp lệ, đối chiếu mã băm SHA-256 trước khi chạy trình cài đặt, hỗ trợ cấu hình ép kiểm tra chữ ký số **Authenticode** (`require_authenticode`, `expected_signer`), kịch bản rollback PowerShell tự động xóa kèm tệp `-wal/-shm/-journal` và khôi phục bản sao lưu theo `manifest.json`.

## 2. Phân tích STRIDE tóm tắt

| Nhóm đe dọa | Kịch bản chính | Biện pháp giảm thiểu đã triển khai |
|---|---|---|
| **Spoofing** | Tiến trình mạo danh công cụ tin cậy (browser/sync/editor) để tuồn file nhạy cảm | Không bỏ qua mù quáng `monitored_apps` / trusted process; vẫn ghi nhận `app_telemetry` / `trusted_telemetry` và đưa vào chuỗi tương quan `SequenceCorrelator`. |
| **Tampering** | Can thiệp tệp cách ly trong Vault hoặc giả mạo bản cập nhật | Kiểm tra SHA-256 hai chiều (`quarantine_file` & `restore_file`), kiểm tra SHA-256 gói cập nhật + chính sách Authenticode. |
| **Repudiation** | Người dùng hoặc AI phủ nhận việc đã duyệt/đề xuất cách ly | Bảng `audit_logs` trong SQLite ghi nhận actor, action, target, status, detail có dấu thời gian, hiển thị trên `SystemMonitorPage`. |
| **Information Disclosure** | Lộ Raw PII/API Key vào SQLite, `agent.log`, hoặc câu trả lời Ollama | `mask()` + `ContextManager.redact_raw_pii()` + `OutputValidator`, kiểm thử tự động Zero Raw PII trong `eval/evaluate_pii_independent.py` & `ai/evaluation/evaluator.py`. |
| **Denial of Service** | Tệp cực lớn, sự kiện dồn dập làm treo Agent/UI hoặc khóa SQLite | `extract_text` giới hạn `max_file_mb`, hàng đợi `queue.Queue(maxsize=20000)` đếm `dropped_events`, `(mtime_ns, size)` cache, LLM worker bất đồng bộ & Ollama Streaming trên `QThread`. |
| **Elevation of Privilege** | Prompt Injection ép AI chạy lệnh shell hoặc kill tiến trình OS / Sentinel | `InputValidator` + `ToolRegistry` allowlist + `PolicyEngine` + `SafetyGuard` + kiến trúc HITL bắt buộc xác nhận từ giao diện PySide6. |

## 3. Giới hạn Ngoài Phạm Vi (Honest Non-Goals)

- Hệ thống hoạt động ở tầng **User-Space** trên Windows (không cài đặt Kernel MiniFilter Driver hoặc NDIS network filter); chi tiết các điểm mù của cảm biến được công bố minh bạch tại [SENSOR_LIMITATIONS.md](SENSOR_LIMITATIONS.md).
- Không kiểm tra nội dung các giao thức mạng mã hóa sâu (TLS/HTTPS MITM decryption) hoặc nội dung bộ nhớ của tiến trình bảo vệ ở mức Kernel (`SYSTEM` / `PPL`).
- AI cục bộ (`Ollama`) phụ thuộc tài nguyên CPU/VRAM thực tế của máy trạm; khi Ollama ngoại tuyến, tầng Rule Engine và UEBA/Hybrid vẫn bảo vệ đầy đủ nhưng tính năng hội thoại/giải thích AI sẽ tạm ngưng.
