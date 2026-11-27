# SENTINEL DLP AI — Enterprise Data Defense v2.0
### Local AI Security Agent for Personal Data Protection and Risky Behavior Detection on Windows

<p align="center">
  <img src="resources/branding/logo-symbol.png" width="120" alt="Sentinel DLP AI Logo" />
  <br>
  <b>Hệ thống Phòng thủ Dữ liệu Cục bộ & Phát hiện Hành vi Rủi ro Ứng dụng AI Trên Windows</b>
  <br>
  <i>Đồ án Tốt nghiệp Kỹ sư An toàn Thông tin — Tác giả: Bùi Anh Đức (BDuc1906)</i>
</p>

---

## 🌟 Điểm nổi bật của Phiên bản 2.0 (Enterprise SOC Edition)

1. **Giao diện Desktop Chuyên nghiệp (Dark SOC Theme):**
   - Xây dựng hoàn toàn trên **PySide6 (Qt for Python)** theo phong cách điều hành an ninh mạng hiện đại (**Enterprise Cybersecurity Dashboard**).
   - Tông màu chuẩn mực: Nền chính `#0B1220`, Sidebar `#111C2E`, Thẻ thông tin `#172337`, Màu nhấn Cyan `#22D3EE`.
   - **Tối ưu hóa độ trễ:** Ứng dụng mô hình **Lazy Loading Pattern**; thời gian mở ứng dụng (**Startup Latency**) đạt $< 350\text{ ms}$, chuyển trang $< 15\text{ ms}$.
   - Tích hợp hiệu ứng mượt mà: Đèn nháy `PulseDot` trạng thái Agent, hiệu ứng nhảy số `QVariantAnimation` trên thẻ KPI, đồng hồ đo rủi ro `RiskScoreGauge`, và thông báo nổi `ToastNotification`.

2. **Động cơ Rủi ro 2 Tầng & Nguyên lý Tối thượng của Luật (Deterministic Rule Supremacy):**
   - **Tầng 1 (Luật xác định R01 - R10):** Phát hiện nhanh dưới $5\text{ ms}$, dựa trên bằng chứng kỹ thuật và kiểm toán toán học.
   - **Tầng 2 (Mô hình Ngôn ngữ Lớn Cục bộ Qwen qua Ollama):** Đóng vai trò làm giàu ngữ cảnh (**Advisory Layer**). LLM chỉ được phép vi chỉnh rủi ro trong biên độ $\pm 15$ điểm và **bị ngăn chặn toán học không được phép hạ điểm vi phạm xuống dưới ngưỡng phát hiện hoặc dập tắt vi phạm luật**.
   - Bất đồng bộ hóa hoàn toàn: Tách việc gọi Ollama vào luồng worker ngầm, ngăn chặn hiện tượng treo vòng lặp sự kiện của Agent.

3. **Học máy Hành vi Người dùng UEBA V2.0 (Isolation Forest):**
   - Vector đặc trưng 20 chiều chuẩn hóa: Mã hóa chu kỳ thời gian góc quay Sin/Cos (Giờ trong ngày, Thứ trong tuần), vận tốc thao tác tệp tin trong cửa sổ trượt 60 giây, tỷ lệ dữ liệu nhạy cảm, độ hỗn loạn Shannon Entropy, và thao tác ghi USB.
   - **Hiệu chuẩn Bách phân vị Thực nghiệm (Empirical Percentile Calibration):** Sử dụng các mốc phân vị $p_{50}$ (Trung vị), $p_{05}$ và $p_{01}$ để ánh xạ hàm quyết định sang thang điểm rủi ro $[0, 100]$ mượt mà, loại bỏ báo động giả do dữ liệu lệch phân phối.
   - Giao diện điều hành UEBA chuyên sâu: Trực quan hóa đặc trưng, theo dõi nhật ký bất thường R11, và quản lý huấn luyện liên tục thông qua worker nền không nghẽn UI.

4. **Vùng Cách ly Mật mã Toàn vẹn (SHA-256 Cryptographic Vault):**
   - Băm SHA-256 từng khối 64KB trước khi cách ly, gán mã định danh bảo mật UUID4.
   - Cơ chế xác thực chống giả mạo (**Anti-Tampering Verification**): Đối chiếu lại băm SHA-256 trước khi khôi phục; từ chối phục hồi nếu tệp tin bị chỉnh sửa trái phép.
   - Cơ chế can thiệp có con người giám sát (**Human-in-the-Loop**): Mọi hành động cách ly hoặc dừng tiến trình chỉ thực thi khi người dùng phê duyệt trên giao diện.

5. **Chính sách Không lưu trữ Dữ liệu Cá nhân Thô (Zero Raw PII Storage):**
   - 100% dữ liệu nhạy cảm (CCCD, Thẻ tín dụng, Token, Mật khẩu) được che giấu (`masking`) trước khi ghi nhận vào SQLite. Không có dữ liệu cá nhân nào bị rò rỉ ra ngoài máy tính.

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
- Cài đặt **Python 3.11+** (Đánh dấu chọn *Add python.exe to PATH*).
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

### 4. Đóng gói Ứng dụng Thành tệp `.exe` Độc lập (PyInstaller)
Nhấp đúp vào **`build.bat`** để tạo bộ cài đặt Portable đặt tại thư mục `dist\SentinelDLP\SentinelDLP.exe`.

---

## 🧪 Đánh giá Thực nghiệm & Kiểm thử Tự động

Hệ thống đi kèm bộ kiểm thử tự động toàn diện và các kịch bản thực nghiệm đo lường hiệu năng:

```powershell
# Chạy toàn bộ 51 bài kiểm thử tự động (Unit & Integration Tests)
python -m unittest discover tests

# Đánh giá độ chính xác của mô hình học máy UEBA trên 100 kịch bản thực nghiệm
python eval/ueba_evaluate.py

# Khởi chạy menu kịch bản tấn công giả lập để demo trước Hội đồng
python scripts/demo_scenarios.py
```

---

## 📚 Tài liệu Đi kèm Đồ án

- [Sổ tay Hướng dẫn Sử dụng (USER_GUIDE.md)](USER_GUIDE.md)
- [Tài liệu Kiến trúc Kỹ thuật (ARCHITECTURE.md)](ARCHITECTURE.md)
- [Chính sách Bảo vệ Dữ liệu & Quyền Riêng tư (PRIVACY.md)](PRIVACY.md)
- [Báo cáo Chi tiết Chương 1-6 (docs/)](docs/)

---

## 📄 Giấy phép & Bản quyền

Dự án được phát triển phục vụ mục đích Nghiên cứu Học thuật và Đồ án Tốt nghiệp Kỹ sư An toàn Thông tin.  
Bản quyền thuộc về tác giả **Bùi Anh Đức (BDuc1906)** theo giấy phép MIT License.
