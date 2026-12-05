# CHƯƠNG 4: HIỆN THỰC HÓA VÀ TRIỂN KHAI HỆ THỐNG
## Sentinel DLP AI — Enterprise Data Defense v2.0

---

## 4.1. Kiến trúc phân tầng mã nguồn

Hệ thống được tổ chức theo kiến trúc phân tách nghiêm ngặt giữa **Lõi bảo mật (Security Agent Core)**, **Tầng dịch vụ (Service Layer)**, **Học máy UEBA V2.0** và **Giao diện người dùng (PySide6 Desktop UI)**:

```text
sentinel-dlp-aiagent/
├── agent/                       # LÕI GIÁM SÁT AN NINH (BACKGROUND AGENT CORE)
│   ├── sensors/                 # Cảm biến hệ thống (Watchdog, psutil, USB Win32) kèm get_health()
│   ├── agent.py                 # Điều phối vòng đời, cache (mtime_ns, size), khôi phục crash & LLM worker
│   ├── correlator.py            # SequenceCorrelator tương quan chuỗi sự kiện 300s (C01-C04)
│   ├── detectors.py             # Nhận diện 12 loại PII & Secret (Regex + Luhn + Ngữ cảnh, Zero Raw PII)
│   ├── file_extractor.py        # Trích xuất văn bản có cấu trúc (CSV, JSON, PDF, Office, Zip, OCR) & ExtractionResult
│   ├── pipeline.py              # Làm giàu sự kiện (Enrichment Pipeline)
│   ├── risk_engine.py           # Hybrid 3-Tier Risk Engine (Rule R01-R11 + UEBA + Correlator, 4 mức severity)
│   ├── ueba.py / ueba_*.py      # Học máy Isolation Forest 20D, thu thập baseline & hiệu chuẩn bách phân vị
│   └── actions.py               # Cách ly/Khôi phục kiểm tra SHA-256 hai chiều, chặn tiến trình & crash recovery
│
├── ai/                          # TRỢ LÝ AI CỤC BỘ & BỘ KIỂM SOÁT AN TOÀN
│   ├── harness/                 # 8 lớp AI Harness (InputValidator, ContextManager, PolicyEngine, ToolRegistry,
│   │                            # ExecutionController, SafetyGuard, OutputValidator, AuditLogger)
│   ├── llm/                     # OllamaClient hỗ trợ NDJSON Streaming, keep_alive & inspect_runtime (/api/ps)
│   ├── agent/                   # SecurityAgentOrchestrator điều phối Tool Calling an toàn
│   └── evaluation/              # AI Evaluation Harness 10 kịch bản (Correctness, Tool, Grounded, Safety, Privacy)
│
├── shared/                      # HẠ TẦNG DÙNG CHUNG (SQLite WAL Schema v3, Paths)
│   ├── paths.py                 # Chuẩn hóa đường dẫn & is_subpath() chống bypass 8.3
│   ├── version.py               # Phiên bản ứng dụng & DB_SCHEMA_VERSION = 3
│   └── storage/                 # DatabaseConnection (RLock + close_all) & Repositories (events, alerts, actions, status, audit)
│
├── app/                         # GIAO DIỆN DESKTOP ENTERPRISE (PYSIDE6)
│   ├── main.py                  # Điểm khởi chạy ứng dụng Desktop, Splash Screen & Single Instance
│   ├── services/                # DatabaseService, SensorHealthService, AgentTools (8 tools), QuarantineService, SettingsService
│   ├── controllers/             # Điều khiển Agent nền & kiểm tra dịch vụ Ollama
│   ├── workers/                 # QThread Workers (AIWorker Streaming, OllamaCheckWorker, UEBAWorker, ScanWorker, UpdateWorker)
│   └── ui/                      # Giao diện 9 phân hệ (Dashboard, Data Protection, System Monitor + Audit Trail, Risk, AI Chat, HITL, Vault, Reports, Settings)
│
├── updater/                     # CƠ CHẾ CẬP NHẬT AN TOÀN (HTTPS, SHA-256, Authenticode & Rollback .bat/.ps1)
├── eval/                        # Bộ kiểm thử thực nghiệm (evaluate_pii_independent, benchmark_hybrid, benchmark_system, validate_mvp, soak_test_windows)
├── docs/                        # Tài liệu đồ án, THREAT_MODEL.md, SENSOR_LIMITATIONS.md
└── build.bat / dlp_agent.spec   # Cấu hình đóng gói PyInstaller (SentinelDLP.exe + SentinelAgent.exe)
```

---

## 4.2. Hiện thực hóa các Cảm biến Điểm cuối (Windows Endpoint Sensors)

### 4.2.1. Cảm biến hệ thống tệp (Watchdog File System Sensor)
Sử dụng thư viện `watchdog` kết nối với API `ReadDirectoryChangesW` của Windows để lắng nghe thời gian thực toàn bộ biến động trong các thư mục được bảo vệ:
- Bắt các sự kiện: `FileCreatedEvent`, `FileModifiedEvent`, `FileMovedEvent`, `FileDeletedEvent`.
- **Cơ chế Debounce & Settle Time:** Khi một file lớn đang được ghi hoặc tải dở, hệ thống trì hoãn một khoảng thời gian ngắn `settle_sec = 1.0s` để file ghi xong hoàn toàn trước khi mở luồng đọc dữ liệu, tránh xung đột khóa tệp (`WinError 32`).

### 4.2.2. Cảm biến thiết bị lưu trữ ngoại vi USB (Win32 USB Monitor)
Tích hợp trực tiếp với API `GetDriveTypeW` từ thư viện `kernel32.dll` thông qua `ctypes`:
- Quét các phân vùng đĩa được kết nối trên Windows.
- Nhận diện chính xác mã loại ổ đĩa: `DRIVE_REMOVABLE = 2`.
- Phát hiện tức thời sự kiện cắm nóng (Plug) hoặc rút thiết bị (Unplug), đồng thời tự động bổ sung ký tự ổ đĩa USB vào phạm vi giám sát của Watchdog.

### 4.2.3. Cảm biến tiến trình và socket mạng (Process & Network Monitor)
Sử dụng `psutil` để quét chu kỳ định kỳ (`process_poll_sec = 10s`):
- Trích xuất danh sách các tệp đang mở (`open_files`) và lọc các tệp nằm trong thư mục bảo vệ.
- Trích xuất danh sách các kết nối socket mạng đang thiết lập (`net_connections`) với trạng thái `ESTABLISHED`.
- Lọc bỏ các địa chỉ IP nội bộ, loopback và link-local bằng module chuẩn `ipaddress`, chỉ cảnh báo khi tiến trình có kết nối ra các địa chỉ IP Public trên Internet.
- **Xử lý quyền hạn:** Bao bọc xử lý ngoại lệ `psutil.AccessDenied` và `psutil.NoSuchProcess` để đảm bảo hệ thống chạy mượt mà ngay cả khi người dùng không có quyền quản trị viên cao nhất (Non-Administrator).

---

## 4.3. Quản lý lưu trữ SQLite với cơ chế WAL và Thread Safety

Để phục vụ mô hình đa tiến trình (Agent chạy nền ghi log và Desktop UI đọc/truy vấn đồng thời), hệ thống cấu hình SQLite theo chuẩn an toàn cao:
1. **Chế độ Write-Ahead Logging (WAL):**
   ```sql
   PRAGMA journal_mode = WAL;
   PRAGMA busy_timeout = 5000;
   PRAGMA synchronous = NORMAL;
   ```
   Cơ chế WAL cho phép nhiều tiến trình đọc dữ liệu đồng thời mà không bị khóa bởi tiến trình ghi, loại bỏ triệt để lỗi `database is locked`.
2. **Quản lý kết nối riêng biệt (Per-thread Connection):**
   `DatabaseService` trong ứng dụng Desktop sử dụng `threading.local()` để cấp phát connection riêng cho từng luồng thực thi, đảm bảo an toàn tuyệt đối khi các worker nền truy vấn song song.

---

## 4.4. Hiện thực hóa Mô-đun Học máy UEBA V2.0

Hệ thống UEBA được phát triển thành một mô-đun hoàn chỉnh theo chu trình khép kín:
1. **Trích xuất đặc trưng (`agent/ueba_features.py`):**
   - Định nghĩa Schema phiên bản `2.0` gồm 20 đặc trưng số học:
     - Biến đổi Sin/Cos thời gian: $\sin(2\pi \cdot \text{hour}/24)$, $\cos(2\pi \cdot \text{hour}/24)$, $\sin(2\pi \cdot \text{day}/7)$, $\cos(2\pi \cdot \text{day}/7)$.
     - Cửa sổ trượt 60 giây đo tần suất tạo, sửa, xóa, đổi tên và di chuyển tệp.
     - Tỷ lệ tệp nhạy cảm và độ hỗn loạn Shannon Entropy.
     - Hoạt động ghi ra thiết bị ngoại vi USB.
   - Hàm `explain_features(x)`: Trích xuất các yếu tố giải thích lý do bất thường bằng tiếng Việt có căn cứ toán học.
2. **Thu thập dữ liệu hành vi (`agent/ueba_collector.py`):**
   - Thu thập chuỗi sự kiện thực tế từ SQLite không chứa dữ liệu thô (Zero Raw PII).
   - Hàm `generate_bootstrap_baseline(n_samples=1200)` tạo tập mẫu chuẩn ban đầu giúp hệ thống hoạt động ngay sau khi cài đặt (Cold-Start Solution).
3. **Huấn luyện và Hiệu chuẩn (`agent/ueba_training.py`):**
   - Chia tập 80/20 Train/Validation.
   - Huấn luyện `IsolationForest(n_estimators=150, contamination=0.03, random_state=2026)`.
   - Hiệu chuẩn bách phân vị thực nghiệm ($p_{50}, p_{05}, p_{01}$) và xuất siêu dữ liệu `model_metadata.json`.
4. **Động cơ suy luận trực tiếp (`agent/ueba.py`):**
   - Cơ chế bảo vệ phiên bản (**Version Guard**): Tự động phát hiện và huấn luyện lại nếu schema không tương thích.
   - Rào chắn vận tốc (**Velocity Guardrail**): Ngăn chặn kích hoạt UEBA (R11) trên các thao tác đơn lẻ vô hại ($file\_rate \le 2$).

---

## 4.5. Hiện thực hóa Vùng Cách ly An toàn (Cryptographic Vault)

Mô-đun `agent/actions.py` hiện thực hóa quy trình cách ly bảo mật cao:
1. **Băm SHA-256 từng khối 64KB:**
   ```python
   def sha256_file(path: Path) -> str:
       h = hashlib.sha256()
       with open(path, "rb") as f:
           while chunk := f.read(65536):
               h.update(chunk)
       return h.hexdigest()
   ```
2. **Che giấu tệp và lưu trữ siêu dữ liệu:**
   - Tệp được di chuyển vào thư mục cách ly với tên định danh ngẫu nhiên UUID4 dạng `Timestamp_UUID4_Filename`.
   - Lưu trữ mã băm gốc, quyền hạn tệp và đường dẫn xuất phát vào `.meta.json`.
3. **Xác thực chống giả mạo khi khôi phục:**
   - Khi người dùng bấm `Khôi phục (Restore)` tại giao diện, hệ thống tính toán lại mã SHA-256 đối chiếu với siêu dữ liệu. Nếu phát hiện sai khác, hệ thống ném ngoại lệ `ValueError` và từ chối khôi phục.

---

## 4.6. Hiện thực hóa Giao diện Người dùng PySide6 Dark SOC

Ứng dụng Desktop được thiết kế với chuẩn thẩm mỹ **Modern Dark Enterprise Cybersecurity**:
1. **Mô hình Khởi tạo Lười (Lazy Loading Pattern) & Cache giao diện:**
   - Trong `MainWindow`, chỉ có `DashboardPage` được khởi tạo tại thời điểm mở ứng dụng.
   - 8 trang chức năng còn lại được đại diện bằng widget giữ chỗ (`placeholder`) và chỉ nạp vào bộ nhớ RAM khi người dùng nhấp chọn lần đầu.
   - `DashboardPage` và `SystemMonitorPage` kiểm tra chữ ký dữ liệu DB để bỏ qua tái vẽ bảng và analytics dư thừa khi nhàn rỗi.
2. **Hiệu ứng Trực quan Động (Subtle Motion Design):**
   - **`MetricCard` (`app/ui/components/metric_card.py`):** Tích hợp đèn tín hiệu nháy tròn `PulseDot` trạng thái Agent và hiệu ứng đếm số `QVariantAnimation` (450ms).
   - **`RiskScoreGauge` (`app/ui/components/risk_gauge.py`):** Widget đồng hồ bán nguyệt 240 độ vẽ bằng `QPainter` khử răng cưa, chuyển màu động theo điểm rủi ro.
   - **`ToastNotification` (`app/ui/components/toast.py`):** Thông báo trượt nhẹ góc màn hình khi phát hiện rủi ro cao hoặc khi duyệt hành động thành công.
   - **`EmptyStateWidget` & `ErrorStateWidget` (`app/ui/components/empty_state.py`):** Hiển thị trạng thái an toàn hoặc lỗi dịch vụ trực quan, không để lại bảng trống rỗng.
3. **Màn hình Khởi động & Nhận diện Thương hiệu:**
   - Màn hình Splash Screen (`resources/images/splash_screen.png`) hiển thị logo khiên an ninh trong khi nạp giao diện.
   - Hộp thoại Giới thiệu (`AboutDialog`): Hiển thị thông số phiên bản Enterprise v2.0, công nghệ và cam kết Zero Raw PII.
   - Khay hệ thống (`TrayManager`): Duy trì bảo vệ ngầm liên tục khi đóng cửa sổ.
