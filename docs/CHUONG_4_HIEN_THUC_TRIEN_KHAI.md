# CHƯƠNG 4: HIỆN THỰC HÓA VÀ TRIỂN KHAI HỆ THỐNG
## Sentinel DLP AI — Enterprise Data Defense v2.0

---

## 4.1. Kiến trúc phân tầng mã nguồn

Hệ thống được tổ chức theo kiến trúc phân tách nghiêm ngặt giữa **Lõi bảo mật (Security Agent Core)**, **Tầng dịch vụ (Service Layer)**, **Học máy UEBA V2.0** và **Giao diện người dùng (PySide6 Desktop UI)**:

```text
D:\dlp-agent\dlp-agent\
├── agent/                       # LÕI GIÁM SÁT AN NINH (DAEMON BACKEND)
│   ├── sensors/                 # Cảm biến hệ thống (Watchdog, psutil, USB Win32)
│   ├── agent.py                 # Bộ điều phối vòng đời, hàng đợi sự kiện & Worker LLM ngầm
│   ├── detectors.py             # Động cơ nhận diện 11 loại PII & Khóa bảo mật (Zero Raw PII)
│   ├── file_extractor.py        # Trích xuất văn bản đa định dạng, Shannon Entropy & OCR
│   ├── pipeline.py              # Làm giàu sự kiện (Enrichment Pipeline)
│   ├── risk_engine.py           # Ma trận luật chấm điểm rủi ro R01-R11 & Deterministic Supremacy
│   ├── ueba.py                  # Động cơ suy luận Isolation Forest & Velocity Guardrails
│   ├── ueba_features.py         # Trích xuất 20 đặc trưng Sin/Cos chu kỳ thời gian & vận tốc tệp
│   ├── ueba_collector.py        # Thu thập dữ liệu hành vi thực tế & khởi tạo Bootstrap Baseline
│   ├── ueba_training.py         # Quy trình huấn luyện, lưu Metadata Versioning & Hiệu chuẩn p50/p05/p01
│   └── actions.py               # Cách ly tệp an toàn (Chunked SHA-256) & Quản lý tiến trình
│
├── app/                         # GIAO DIỆN DESKTOP ENTERPRISE (PYSIDE6)
│   ├── main.py                  # Điểm khởi chạy chính ứng dụng Desktop & Splash Screen
│   ├── theme/                   # Bảng màu Dark SOC (#0B1220) & dark.qss
│   ├── services/                # Dịch vụ SQLite WAL, Cấu hình, Thông báo Windows & Database Service
│   ├── controllers/             # Điều khiển tiến trình ngầm và kiểm tra trạng thái Agent
│   ├── workers/                 # Luồng nền QThread (OllamaCheckWorker, UEBAWorker, ScanWorker)
│   └── ui/                      # Giao diện Sidebar, TitleBar, Dialogs, Pages và Components
│       ├── components/          # MetricCard (Counter/Pulse), RiskScoreGauge, ToastNotification, EmptyState
│       ├── dialogs/             # AboutDialog, ConfirmationDialog
│       └── pages/               # 9 Phân hệ chức năng (Dashboard, Data Protection, Incident Center...)
│
├── resources/                   # TÀI NGUYÊN THƯƠNG HIỆU & HÌNH ẢNH
│   ├── branding/                # Logo biểu tượng, Logo ngang, Logo nhận diện
│   ├── icons/                   # app_icon.ico, app_icon.png, tray_icon.png
│   └── images/                  # splash_screen.png phong cách Dark SOC
│
├── data/                        # DỮ LIỆU CỤC BỘ & MÔ HÌNH HỌC MÁY
│   ├── dlp_agent.db             # Cơ sở dữ liệu SQLite WAL (events, alerts, actions)
│   ├── ueba_model.joblib        # Mô hình Isolation Forest đã huấn luyện
│   ├── model_metadata.json      # Metadata schema phiên bản và mốc bách phân vị hiệu chuẩn
│   └── eval/                    # Báo cáo thực nghiệm tự động (Evaluation & Comparison Reports)
│
├── run_app.py                   # Script khởi chạy ứng dụng chính
├── run_app.bat                  # Thực thi nhanh 1-click cho người dùng Windows (CRLF safe)
└── build.bat / dlp_agent.spec   # Cấu hình đóng gói PyInstaller thành file .exe độc lập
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
1. **Mô hình Khởi tạo Lười (Lazy Loading Pattern):**
   - Trong `MainWindow`, chỉ có `DashboardPage` được khởi tạo tại thời điểm mở ứng dụng.
   - 8 trang chức năng còn lại được đại diện bằng widget giữ chỗ (`placeholder`) và chỉ nạp vào bộ nhớ RAM khi người dùng nhấp chọn lần đầu.
   - Giảm độ trễ khởi động (**Startup Latency**) xuống $< 350\text{ ms}$.
2. **Hiệu ứng Trực quan Động (Subtle Motion Design):**
   - **`MetricCard` (`app/ui/components/metric_card.py`):** Tích hợp đèn tín hiệu nháy tròn `PulseDot` trạng thái Agent và hiệu ứng đếm số `QVariantAnimation` (450ms).
   - **`RiskScoreGauge` (`app/ui/components/risk_gauge.py`):** Widget đồng hồ bán nguyệt 240 độ vẽ bằng `QPainter` khử răng cưa, chuyển màu động theo điểm rủi ro.
   - **`ToastNotification` (`app/ui/components/toast.py`):** Thông báo trượt nhẹ góc màn hình khi phát hiện rủi ro cao hoặc khi duyệt hành động thành công.
   - **`EmptyStateWidget` & `ErrorStateWidget` (`app/ui/components/empty_state.py`):** Hiển thị trạng thái an toàn hoặc lỗi dịch vụ trực quan, không để lại bảng trống rỗng.
3. **Màn hình Khởi động & Nhận diện Thương hiệu:**
   - Màn hình Splash Screen (`resources/images/splash_screen.png`) hiển thị logo khiên an ninh trong khi nạp giao diện.
   - Hộp thoại Giới thiệu (`AboutDialog`): Hiển thị thông số phiên bản Enterprise v2.0, công nghệ và cam kết Zero Raw PII.
   - Khay hệ thống (`TrayManager`): Duy trì bảo vệ ngầm liên tục khi đóng cửa sổ.
