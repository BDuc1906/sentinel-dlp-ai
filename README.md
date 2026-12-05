# SENTINEL DLP AI — Enterprise Data Defense v2.2
### Local AI Security Agent for Personal Data Protection and Risky Behavior Detection on Windows

<p align="center">
  <img src="resources/branding/logo-symbol.png" width="120" alt="Sentinel DLP AI Logo" />
  <br>
  <b>Hệ thống Phòng thủ Dữ liệu Cục bộ & Phát hiện Hành vi Rủi ro Ứng dụng AI Trên Windows</b>
  <br>
  <i>Đồ án Tốt nghiệp Kỹ sư An toàn Thông tin — Tác giả: Bùi Anh Đức (BDuc1906)</i>
</p>

---

## 🌟 Điểm nổi bật kỹ thuật

1. **Giao diện Desktop Dark SOC (PySide6 + Lazy Loading + Cache):**
   - Giao diện PySide6 Dark SOC gồm 9 phân hệ: Dashboard (chẩn đoán sức khỏe từng cảm biến & giới hạn kỹ thuật), Quét bảo vệ dữ liệu (`exclude_dirs`), Giám sát sự kiện & tab Kiểm toán (`audit_logs`), Ma trận luật & UEBA, Trợ lý AI Streaming, Trung tâm phê duyệt HITL, Quarantine Vault (SHA-256), Báo cáo kiểm toán và Cài đặt + Cập nhật an toàn (HTTPS + SHA-256 + Authenticode + Rollback).

2. **Động cơ Rủi ro Kết hợp 3 Tầng & Tương quan Chuỗi Sự kiện (`agent/correlator.py`):**
   - **Tầng 1 (Deterministic Rule Engine R01–R11)** giữ nguyên tắc *Deterministic Rule Supremacy*.
   - **Tầng 2 (UEBA Isolation Forest 20D)** với hiệu chuẩn bách phân vị $p_{50}, p_{05}, p_{01}$.
   - **Tầng 3 (Hybrid Fusion + SequenceCorrelator)** liên kết chuỗi đa sự kiện trong cửa sổ 300s (C01–C04), phân cấp 4 mức `low` / `medium` / `high` / `critical`, xuất lý do và độ tin cậy `confidence`.

3. **Trợ lý AI Cục bộ an toàn với AI Agent Harness 8 lớp & Streaming:**
   - Gói điều phối `ai/` bảo vệ Local Ollama (`qwen3.5:4b`) bằng 8 lớp backend: `InputValidator`, `ContextManager` (`<untrusted_evidence>`), `PolicyEngine`, `ToolRegistry` (7 công cụ Read-Only + `propose_response_action` HITL), `ExecutionController` (Timeout/Retry/Cancel), `SafetyGuard` (chống bypass 8.3 & bảo vệ hệ thống), `OutputValidator`, và `HarnessAuditLogger`.
   - Hỗ trợ NDJSON Streaming (`think=False`, `num_ctx=2048`, `keep_alive=10m`), nút Dừng sinh và theo dõi CPU/GPU offload (`/api/ps`).

4. **Vùng Cách ly Toàn vẹn SHA-256 Hai Chiều & Chính sách Zero Raw PII Storage:**
   - Kiểm tra SHA-256 trước và sau di chuyển (khi cách ly và khi khôi phục) kèm cơ chế tự rollback và khôi phục trạng thái sau crash SQLite Schema v3.
   - Che giấu 100% chuỗi PII/Secret thô trước khi lưu SQLite/log hoặc gửi tới LLM.

---

## 🏛️ Kiến trúc Tổng thể Hệ thống

```
  [ Cảm biến Windows ]          [ Làm giàu & Phân tích ]        [ Động cơ Rủi ro Kết hợp ]
   - File Watchdog (I/O)   ──>   - Trích xuất tệp đa định dạng ──> - 10 Luật xác định R01-R10 (<5ms)
   - Process psutil              - Nhận diện 11 loại PII/Secret     - UEBA Isolation Forest R11 (20 Dim)
   - USB Win32 Sensor            - Shannon Entropy (0.0 - 8.0)      - Deterministic Rule Supremacy
                                                                             │
                                                                   [ Lưu trữ Cục bộ SQLite WAL ]
                                                                             │
       ┌─────────────────────────────────────────────────────────────────────┴────────────────────────────────┐
       ▼                                                                                                      ▼
[ Worker AI Bất đồng bộ ]                                                                     [ PySide6 Dark SOC UI ]
 - Hàng đợi phân tích ngầm                                                                     - Tổng quan Dashboard (KPI Pulse)
 - Local LLM Qwen 3.5 (Ollama)                                                                 - Bảo vệ dữ liệu & Quét nhạy cảm
 - Làm giàu ngữ cảnh & đề xuất                                                                - Giám sát tiến trình & sự kiện
                                                                                              - Trí tuệ UEBA & Quản lý Model
                                                                                              - Xử lý sự cố Human-in-the-Loop
                                                                                              - Vùng cách ly an toàn (SHA-256)
                                                                                              - Báo cáo kiểm toán & Cài đặt
```

---

## 📂 Danh mục 11 Quy tắc An ninh (Rule Catalog)

| Mã | Tên quy tắc hệ thống | Cơ chế phát hiện | Hành động đề xuất |
|---|---|---|---|
| **R01** | `R01_SENSITIVE_FILE` | Tạo/chỉnh sửa tệp chứa nhiều dữ liệu nhạy cảm (PII/Secret) | Thông báo Desktop |
| **R02** | `R02_SENSITIVE_TO_USB` | Sao chép tệp tin chứa dữ liệu nhạy cảm ra thiết bị USB | Yêu cầu xác nhận (HITL) |
| **R03** | `R03_MASS_USB_COPY` | Sao chép hàng loạt tệp ($\ge 10$ tệp/60s) ra thiết bị ngoại vi | Yêu cầu xác nhận (HITL) |
| **R04** | `R04_ARCHIVE_SENSITIVE` | Tạo tệp nén (zip/rar/7z) chứa dữ liệu nhạy cảm | Cách ly tệp (Vault) |
| **R05** | `R05_MASS_FILE_ACCESS` | Tiến trình lạ truy cập đồng thời hàng loạt tệp tin ($\ge 15$ tệp/30s) | Kết thúc tiến trình |
| **R06** | `R06_EXTENSION_DISGUISE` | Đổi đuôi tệp nhạy cảm sang đuôi che giấu (`.dat`, `.tmp`, `.bin`) | Cách ly tệp (Vault) |
| **R07** | `R07_RANSOM_LIKE_RENAME` | Hàng loạt tệp bị đổi sang cùng đuôi lạ (Dấu hiệu Ransomware) | Yêu cầu xác nhận (HITL) |
| **R08** | `R08_MASS_DELETE` | Xóa hàng loạt tệp tin trong thời gian ngắn ($\ge 20$ tệp/30s) | Yêu cầu xác nhận (HITL) |
| **R09** | `R09_NET_WITH_FILES` | Tiến trình lạ vừa đọc tệp vừa mở kết nối socket ra Internet | Kết thúc tiến trình |
| **R10** | `R10_HIGH_ENTROPY_ENCRYPTED` | Tệp có độ hỗn loạn Shannon Entropy cao ($> 7.2 / 8.0$) | Yêu cầu xác nhận (HITL) |
| **R11** | `R11_UEBA_ANOMALY` | Hành vi bất thường ngoài quy luật nền (Isolation Forest 20D) | Yêu cầu xác nhận (HITL) |

---

## 🚀 Cài đặt & Khởi chạy (Windows 10 / 11)

### 1. Chuẩn bị Môi trường
- Cài đặt **Python 3.11+** (CI tự động kiểm thử trên **Python 3.13**; tương thích **Python 3.14**, giao diện thuần PySide6 — không phụ thuộc Streamlit).
- Cài đặt **[Ollama for Windows](https://ollama.com)** và tải mô hình AI cục bộ:
  ```powershell
  ollama pull qwen3.5:4b
  ```

### 2. Cài đặt Thư viện Phụ thuộc
Nhấp đúp chuột vào tệp tin **`install.bat`** hoặc thực thi lệnh sau trong PowerShell:
```powershell
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
```

### 3. Khởi chạy Ứng dụng Desktop PySide6
Nhấp đúp vào **`run_app.bat`** (hoặc chạy lệnh `python run_app.py`).

### 4. Đóng gói & Phát hành An toàn (PyInstaller + Inno Setup + Checksums)
- Nhấp đúp **`packaging\build_installer.bat`** hoặc chạy `pyinstaller dlp_agent.spec --noconfirm` để build 2 tệp thực thi (`SentinelDLP.exe` + `SentinelAgent.exe`) trong `dist\SentinelDLP\`.
- Quy trình CI/CD ([ci.yml](.github/workflows/ci.yml)) tự động chạy `ruff`, `mypy`, `bandit`, `pip-audit`, bộ test đầy đủ, đóng gói PyInstaller và xuất mã băm kiểm chứng `SHA256SUMS.txt`. Hỗ trợ kiểm tra chữ ký Authenticode khi phân phối chứng chỉ ký số nội bộ/thương mại (`updater.require_authenticode`).

---

## 🧪 Đánh giá Thực nghiệm & Kiểm thử Tự động

Hệ thống đi kèm bộ kiểm thử tự động toàn diện và các kịch bản thực nghiệm đo lường hiệu năng:

```powershell
# Chạy toàn bộ bộ kiểm thử tự động (kiểm soát ResourceWarning SQLite)
python -W error::ResourceWarning -m unittest discover -s tests -t . -v

# Đánh giá PII trên corpus tệp thực đa định dạng (CSV, JSON, .env, .log, .pem, TXT)
python -m eval.evaluate_pii_independent

# Đối sánh 3 chế độ phát hiện rủi ro (Rule-Only vs UEBA-Only vs Hybrid 3-Tier)
python -m eval.benchmark_hybrid

# Kiểm định an toàn, quyền riêng tư và công cụ AI Harness (Evaluation Harness)
python -m ai.evaluation.evaluator --mode deterministic

# Đo tài nguyên, độ trễ toàn hệ thống & Soak test Windows
python -m eval.benchmark_system
python -m eval.soak_test_windows --duration-sec 4
python -m eval.validate_mvp
```

---

## 📚 Tài liệu Đi kèm Đồ án

- [Mô hình Đe dọa & Ranh giới Tin cậy (docs/THREAT_MODEL.md)](docs/THREAT_MODEL.md)
- [Giới hạn Kỹ thuật Cảm biến (docs/SENSOR_LIMITATIONS.md)](docs/SENSOR_LIMITATIONS.md)
- [Sổ tay Hướng dẫn Sử dụng (USER_GUIDE.md)](USER_GUIDE.md)
- [Tài liệu Kiến trúc Kỹ thuật (ARCHITECTURE.md)](ARCHITECTURE.md)
- [Chính sách Bảo vệ Dữ liệu & Quyền Riêng tư (PRIVACY.md)](PRIVACY.md)
- [Báo cáo Chi tiết Chương 1-6 (docs/)](docs/)

---

## 📄 Giấy phép & Bản quyền

Dự án được phát triển phục vụ mục đích Nghiên cứu Học thuật và Đồ án Tốt nghiệp Kỹ sư An toàn Thông tin.  
Bản quyền thuộc về tác giả **Bùi Anh Đức (BDuc1906)** theo giấy phép MIT License.
