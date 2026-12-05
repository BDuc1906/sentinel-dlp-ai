# TÀI LIỆU KIẾN TRÚC HỆ THỐNG (SYSTEM ARCHITECTURE)
## Sentinel DLP AI — Enterprise Data Defense v2.0

> Tài liệu mô tả chi tiết kiến trúc phần mềm, nguyên lý thiết kế, mô hình dữ liệu và các luồng xử lý kỹ thuật của hệ thống **Sentinel DLP AI**.

---

## 1. Tổng quan Kiến trúc Đa tầng (Multi-Tier Architecture)

Sentinel DLP AI được thiết kế theo mô hình phân tầng chặt chẽ nhằm đảm bảo **tính độc lập, hiệu năng cao và độ an toàn tuyệt đối** trong môi trường Windows Desktop:

```mermaid
flowchart TD
    subgraph SENSORS ["1. TẦNG CẢM BIẾN (Sensors & Ingestion)"]
        FW["File Watcher (Watchdog)"]
        PM["Process Monitor (psutil)"]
        UM["USB Monitor (Win32)"]
    end

    subgraph PIPELINE ["2. TẦNG LÀM GIÀU & PHÂN TÍCH NỘI DUNG (Pipeline & Detectors)"]
        FX["File Extractor (ExtractionResult + Cache mtime_ns/size)"]
        DET["PII & Secret Detectors (12 thực thể, Regex + Luhn + Ngữ cảnh)"]
        ENT["Shannon Entropy Calculator (0.0 - 8.0)"]
    end

    subgraph ENGINE ["3. TẦNG ĐỘNG CƠ PHÁT HIỆN KẾT HỢP 3 TẦNG (Hybrid 3-Tier Risk Engine)"]
        RULES["Tầng 1: Deterministic Rule Engine (R01 - R11)"]
        UEBA["Tầng 2: UEBA Isolation Forest (20D + Percentile Calibration)"]
        CORR["Tầng 3: SequenceCorrelator (C01-C04 trong 300s) + Fusion<br/>4 Mức Rủi Ro (Low/Medium/High/Critical)"]
    end

    subgraph ASYNC_LLM ["4. TẦNG AI AGENT HARNESS & OLLAMA STREAMING"]
        QUEUE["Async LLM Queue & Streaming QThread (think=False)"]
        HARNESS["8-Layer AI Harness (Input/Context/Policy/Allowlist/Safety/Output/Audit)"]
        WORKER["Local Ollama Qwen3.5 + 8 Controlled AI Tools (HITL Proposals)"]
    end

    subgraph STORAGE ["5. TẦNG LƯU TRỮ AN TOÀN (SQLite Schema v3 + Zero Raw PII)"]
        DB[("SQLite WAL v3 (events, alerts.event_id, actions, status, audit_logs)")]
        VAULT["Quarantine Vault (2-Way SHA-256 + UUID4 + Atomic Rollback)"]
    end

    subgraph GUI ["6. GIAO DIỆN DESKTOP DARK SOC (PySide6 UI)"]
        DASH["SOC Dashboard + Sensor Health & Limitations"]
        UEBA_UI["UEBA Center & System Monitor (Events + Audit Trail)"]
        HITL["Incident Center (Human-in-the-Loop Approve/Reject)"]
    end

    SENSORS --> PIPELINE
    PIPELINE --> ENGINE
    ENGINE -->|Alerts phát sinh| STORAGE
    ENGINE -->|Ủy thác phân tích sâu| QUEUE
    QUEUE --> WORKER
    WORKER -->|Cập nhật lời giải thích| STORAGE
    STORAGE <--> GUI
```

---

## 2. Nguyên lý Thiết kế Cốt lõi (Design Principles)

1. **Deterministic Rule Supremacy (Nguyên lý Tối thượng của Luật Xác định):**
   - Động cơ luật (R01 - R10) đại diện cho các chính sách an ninh tuyệt đối, có thể chứng minh toán học và kiểm toán minh bạch.
   - Mô hình ngôn ngữ lớn (Local LLM) đóng vai trò là tầng tư vấn ngữ cảnh (**Advisory Layer**). LLM chỉ được phép điều chỉnh biên độ rủi ro tối đa $\pm 15$ điểm và **tuyệt đối không bao giờ được phép hạ điểm số vi phạm xuống dưới ngưỡng phát hiện (`alert_min`) hoặc dập tắt các vi phạm luật đã xác nhận**.
   - Công thức kẹp điểm:
     $$\text{score}_{\text{final}} = \max\left(\text{threshold}_{\text{min}}, \min\left(100, \text{score}_{\text{rule}} + \Delta_{\text{llm}}\right)\right)$$

2. **Zero Raw PII Storage (Không lưu trữ Dữ liệu Cá nhân Thô):**
   - Mọi thực thể nhạy cảm (CCCD, Số thẻ, Token, Password) sau khi trích xuất được che giấu (`masking`) ngay lập tức trước khi ghi vào SQLite:
     $$\text{Raw: } 001201012345 \longrightarrow \text{Masked: } ***2345$$
   - Không lưu trữ nội dung tệp tin vào cơ sở dữ liệu; chỉ lưu chỉ số băm SHA-256, dung lượng, và độ hỗn loạn Shannon Entropy.

3. **Bất đồng bộ hóa & Streaming kiểm soát qua AI Harness (`ai/`):**
   - Tách biệt hoàn toàn vòng lặp sự kiện chính của Agent (`agent/agent.py`) khỏi thời gian suy luận của LLM (`agent/llm.py` / `ai/llm/ollama_client.py`).
   - Cảnh báo được ghi ngay vào SQLite (với khóa liên kết `event_id`) độc lập với tốc độ phần cứng AI; trên giao diện trò chuyện (`AssistantPage`), sử dụng NDJSON Streaming (`think=False`, `num_ctx=2048`, `keep_alive="10m"`) kèm nút Hủy và kiểm tra phần cứng `/api/ps`.
   - Mọi yêu cầu, lời gọi công cụ (7 Read-Only + 1 `propose_response_action` HITL) và kết quả đầu ra đều chịu sự kiểm soát bắt buộc ở backend bởi `AIHarnessRuntime` (8 lớp kiểm soát) và ghi nhật ký vào bảng `audit_logs`.
   - Phân tích chi tiết mô hình đe dọa và giới hạn User-Space xem thêm tại [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) và [docs/SENSOR_LIMITATIONS.md](docs/SENSOR_LIMITATIONS.md).

---

## 3. Kiến trúc Học máy UEBA (Isolation Forest V2.0)

Mô-đun UEBA (`agent/ueba.py`, `agent/ueba_features.py`, `agent/ueba_training.py`, `agent/ueba_collector.py`) vận hành theo quy trình toán học chặt chẽ:

### 3.1. Vector Đặc trưng 20 Chiều (Feature Schema)
Để mô tả đầy đủ hành vi người dùng mà không phụ thuộc vào dữ liệu thô, vector $\mathbf{x} \in \mathbb{R}^{20}$ bao gồm:
- **Chu kỳ Thời gian Sin/Cos (4 chiều):**
  $$x_0 = \sin\left(\frac{2\pi \cdot \text{hour}}{24}\right), \quad x_1 = \cos\left(\frac{2\pi \cdot \text{hour}}{24}\right)$$
  $$x_2 = \sin\left(\frac{2\pi \cdot \text{day}}{7}\right), \quad x_3 = \cos\left(\frac{2\pi \cdot \text{day}}{7}\right)$$
- **Vận tốc Thao tác Tệp Cửa sổ Trượt 60 giây (7 chiều):**
  - Tần suất tệp tin trong 60s ($x_4$), Số tệp tạo mới ($x_5$), Sửa đổi ($x_6$), Xóa ($x_7$), Đổi tên ($x_8$), Di chuyển ($x_9$), Số loại phần mở rộng duy nhất ($x_{10}$).
- **Chỉ số Nhạy cảm & Rủi ro Dữ liệu (4 chiều):**
  - Số lượng tệp nhạy cảm trong 60s ($x_{11}$), Tỷ lệ tệp nhạy cảm ($x_{12}$), Điểm nhạy cảm trung bình ($x_{13}$), Điểm nhạy cảm tối đa ($x_{14}$).
- **Độ Hỗn loạn Shannon Entropy (3 chiều):**
  - Entropy trung bình ($x_{15}$), Số tệp có entropy cao $> 7.2$ ($x_{16}$), Tỷ lệ tệp entropy cao ($x_{17}$).
- **Hoạt động Thiết bị Ngoại vi USB (2 chiều):**
  - Số thao tác ghi ra USB trong 60s ($x_{18}$), Số tệp nhạy cảm ghi ra USB ($x_{19}$).

### 3.2. Hiệu chuẩn Phân phối Bách phân vị Thực nghiệm (Empirical Percentile Calibration)
Hàm tính điểm thô `decision_function` của Isolation Forest trả về giá trị không chuẩn hóa. Hệ thống áp dụng phương pháp hiệu chuẩn thực nghiệm dựa trên các mốc bách phân vị trích xuất từ tập kiểm định bình thường:
$$\text{Percentiles: } p_{50} \text{ (Trung vị)}, \quad p_{05} \text{ (Phần trăm thứ 5)}, \quad p_{01} \text{ (Phần trăm thứ 1)}$$
Điểm chuẩn hóa $\text{Score} \in [0, 100]$ được nội suy phân đoạn mượt mà, phản ánh chính xác độ lệch chuẩn của hành vi mà không gây ra báo động giả cục bộ.

---

## 4. Cơ chế Bảo mật Vùng Cách ly (Quarantine Vault)

Để ngăn ngừa tệp tin độc hại tiếp tục lây lan hoặc bị can thiệp trái phép, quy trình cách ly và khôi phục tuân thủ giao thức an toàn:
1. **Kiểm tra và Băm Khối (Chunked SHA-256):**
   - Đọc tệp theo từng khối 64KB để không làm tràn bộ nhớ RAM (Zero Memory Blowup) ngay cả với tệp dung lượng lớn.
2. **Che giấu Định danh (Obfuscation):**
   - Tệp được di chuyển vào Vault với định danh: `YYYYMMDD_HHMMSS_<UUID4>_<TênTệpGốc>`.
   - Lưu trữ siêu dữ liệu bảo mật trong `.meta.json` (SHA-256 ban đầu, thời gian, quyền hạn, đường dẫn gốc).
3. **Xác thực Toàn vẹn trước khi Khôi phục (Anti-Tampering Verification):**
   - Khi người dùng bấm `Khôi phục (Restore)` tại giao diện, hệ thống tính lại mã băm SHA-256 của tệp trong Vault.
   - Nếu $\text{SHA-256}_{\text{hiện tại}} \neq \text{SHA-256}_{\text{gốc}}$, hệ thống ném ngoại lệ `ValueError` và lập tức từ chối khôi phục để bảo vệ hệ thống.

---

## 5. Tối ưu Giao diện Desktop PySide6 (Smooth & Responsive UI)

Để đảm bảo phần mềm hoạt động như một giải pháp bảo mật thương mại mượt mà:
1. **Khởi tạo Lười (Lazy Loading Pattern) & Cache giao diện:**
   - Chỉ khởi tạo duy nhất trang `DashboardPage` khi khởi động ứng dụng; 8 trang còn lại được đại diện bởi các `placeholder` widget và chỉ nạp vào bộ nhớ khi người dùng nhấp chọn lần đầu tiên.
   - `DashboardPage` và `SystemMonitorPage` kiểm tra chữ ký dữ liệu DB để tránh tính toán lại analytics hoặc dựng lại bảng sự kiện/kiểm toán khi nhàn rỗi.
2. **Tách Biệt Luồng Hoàn toàn (Zero UI Freezing):**
   - Các tác vụ kiểm tra trạng thái bên ngoài (Ollama HTTP ping, Huấn luyện Isolation Forest, Quét tệp tin) đều được đóng gói trong các lớp kế thừa `QThread` (`OllamaCheckWorker`, `UEBAWorker`, `ScanWorker`).
   - Giao diện chính tiếp nhận tiến độ qua cơ chế `Qt Signals/Slots` an toàn luồng, không bao giờ rơi vào trạng thái "Not Responding".
3. **Hiệu ứng Trực quan Tinh tế (Subtle Motion Design):**
   - `MetricCard` tích hợp `QVariantAnimation` đếm số mượt mà (450ms).
   - Đèn nháy `PulseDot` hiển thị trạng thái Agent trực quan.
   - `RiskScoreGauge` vẽ vòng cung bán nguyệt bằng `QPainter` với khử răng cưa và chuyển màu động.
   - Thông báo nổi `ToastNotification` trượt nhẹ góc màn hình.
