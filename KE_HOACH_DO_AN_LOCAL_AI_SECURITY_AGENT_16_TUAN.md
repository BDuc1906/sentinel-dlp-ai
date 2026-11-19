# KẾ HOẠCH TRIỂN KHAI ĐỒ ÁN TỐT NGHIỆP – LOCAL AI SECURITY AGENT

> **Tài liệu điều hành dự án (Master Implementation Plan)**  
> Phiên bản: 1.0  
> Nền tảng mục tiêu: Windows 10/11  
> Thời lượng: 16 tuần (4 tháng)  
> Hướng phát triển: PySide6 Desktop + Background Security Agent + Hybrid Detection + Local LLM  
> Source nền: repository được đóng gói trong `repomix-output.xml`

---

## 0. Cách sử dụng tài liệu

Tài liệu này là kế hoạch triển khai và nghiệm thu, không phải tuyên bố rằng mọi chức năng đã hoàn thành. Mỗi đầu việc cần được chuyển sang trạng thái tương ứng:

- `[ ]` Chưa thực hiện.
- `[-]` Đang thực hiện.
- `[x]` Đã hoàn thành và có bằng chứng kiểm thử.
- `[!]` Bị chặn hoặc cần quyết định.

Chỉ đánh dấu `[x]` khi có kết quả kiểm thử, ảnh chụp, log hoặc commit chứng minh. Không đánh dấu hoàn thành chỉ vì giao diện đã được dựng hoặc code đã được viết.

**Nguyên tắc triển khai:** phát triển tiếp trên backend hiện có; chuyển giao diện Streamlit sang PySide6; sửa các lỗi kiến trúc và giới hạn trước khi mở rộng tính năng; giữ toàn bộ xử lý dữ liệu và suy luận AI ở cục bộ trong chế độ vận hành.

---

# PHẦN I – ĐỊNH HƯỚNG VÀ PHẠM VI SẢN PHẨM

## 1. Tên đề tài

**Xây dựng AI Agent cục bộ hỗ trợ bảo vệ dữ liệu cá nhân và phát hiện hành vi rủi ro trên máy tính.**

Tên tiếng Anh đề xuất:

*Development of a Local AI Agent for Personal Data Protection and Risky Behavior Detection on Computers.*

## 2. Mục tiêu sản phẩm

Xây dựng một phần mềm bảo mật desktop chạy trên Windows, có khả năng:

1. Quét những thư mục do người dùng chủ động lựa chọn để nhận diện dữ liệu cá nhân và dữ liệu nhạy cảm.
2. Theo dõi các sự kiện tệp, tiến trình, thiết bị lưu trữ di động và một số dấu hiệu kết nối mạng.
3. Phát hiện hành vi rủi ro bằng bộ quy tắc có trạng thái và mô hình Machine Learning không giám sát.
4. Sử dụng mô hình ngôn ngữ chạy cục bộ để giải thích cảnh báo, tra cứu sự kiện và hỗ trợ điều tra.
5. Hiển thị cảnh báo, lịch sử, tình trạng bảo vệ và công cụ xử lý qua giao diện PySide6.
6. Cho phép người dùng phê duyệt trước khi thực hiện hành động ảnh hưởng đến tệp hoặc tiến trình.
7. Vận hành được khi không có Internet sau khi đã cài đặt và tải mô hình cần thiết.

## 3. Định vị sản phẩm

Sản phẩm thuộc nhóm công cụ **Endpoint Data Protection / DLP hỗ trợ bởi Local AI**, có một số chức năng giám sát và phát hiện hành vi kiểu EDR. Không quảng bá sản phẩm là antivirus hoặc EDR thương mại hoàn chỉnh.

Cách mô tả chính xác:

> Hệ thống hỗ trợ phát hiện dữ liệu nhạy cảm và một số hành vi rủi ro trên các vùng được người dùng cấu hình. Hệ thống kết hợp luật, phân tích bất thường và mô hình ngôn ngữ cục bộ để đưa ra cảnh báo, giải thích và đề xuất xử lý. Kết quả là tín hiệu hỗ trợ người dùng, không phải kết luận tuyệt đối rằng một tiến trình là mã độc.

## 4. Kiến trúc công nghệ chốt

| Lớp | Công nghệ | Trách nhiệm |
|---|---|---|
| Desktop UI | PySide6 / Qt Widgets | Giao diện chính, điều hướng, biểu đồ, thông báo, System Tray |
| Desktop controller | Python + QProcess | Khởi chạy, dừng, kiểm tra tiến trình Agent |
| Background Agent | Python | Thu thập sự kiện, xử lý pipeline, đánh giá rủi ro |
| File monitoring | Watchdog | Theo dõi thay đổi trong thư mục được cho phép |
| Process monitoring | psutil; cân nhắc Sysmon/ETW sau | Thu thập tiến trình, tệp đang mở, kết nối khả dụng |
| PII detection | Regex + kiểm tra hợp lệ; Presidio tùy chọn | Nhận diện dữ liệu cá nhân |
| File extraction | python-docx, openpyxl, pypdf, ZIP | Trích xuất văn bản từ định dạng hỗ trợ |
| Rule detection | Python Rule Engine | Phát hiện hành vi đã định nghĩa |
| Machine Learning | scikit-learn – Isolation Forest | Phát hiện sự kiện bất thường so với baseline |
| Local LLM | Ollama + model Qwen đã tải | Giải thích, hỏi đáp, hỗ trợ điều tra |
| Storage | SQLite (WAL) | Lưu sự kiện, cảnh báo, hành động, cấu hình và trạng thái |
| Packaging | PyInstaller hoặc Nuitka / pyside6-deploy | Đóng gói ứng dụng Windows |
| Testing | unittest hiện có + pytest tùy quyết định | Kiểm thử đơn vị, tích hợp và đầu-cuối |

**Không đổi công nghệ trong quá trình triển khai nếu không có lý do kỹ thuật và quyết định ghi nhận.** Không viết lại backend chỉ để đổi framework giao diện.

## 5. Phạm vi chức năng chính

### 5.1. Phân hệ A – Personal Data Protection

- Chọn, thêm, sửa, xóa thư mục được bảo vệ.
- Quét thủ công và hỗ trợ quét theo lịch nếu kịp tiến độ.
- Nhận diện: email, số điện thoại Việt Nam, CCCD/CMND theo quy tắc, mã số thuế, số tài khoản theo ngữ cảnh, thẻ thanh toán theo Luhn/BIN, mật khẩu/secret, API key, chuỗi kết nối cơ sở dữ liệu, dấu hiệu tài liệu bảng lương.
- Đọc các định dạng ưu tiên: TXT, CSV, TSV, JSON, LOG, DOCX, XLSX/XLSM, PDF có lớp văn bản, ZIP.
- OCR ảnh chỉ bật nếu kiểm thử Windows xác nhận ổn định; OCR PDF scan là phần mở rộng, không cam kết ở MVP.
- Hiển thị loại dữ liệu, số lượng, đường dẫn, thời điểm và mức nhạy cảm.
- Che giá trị dữ liệu cá nhân trong UI, log, database và prompt gửi đến LLM.

### 5.2. Phân hệ B – System Behavior Monitoring

- Theo dõi tạo, sửa, di chuyển/đổi tên, xóa tệp trong thư mục được chọn.
- Phát hiện thiết bị lưu trữ di động được gắn vào máy và theo dõi sự kiện ghi tệp khi khả thi.
- Thu thập PID, tên tiến trình, đường dẫn executable, PPID và các thông tin psutil có thể truy cập.
- Ghi nhận kết nối mạng theo tiến trình nếu Windows/psutil cung cấp quyền truy cập.
- Tương quan hoạt động tiến trình – tệp – kết nối mạng ở mức tín hiệu; không tuyên bố đọc được nội dung HTTPS hay chứng minh truyền dữ liệu chỉ từ việc có kết nối.
- Hiển thị lỗi cảm biến và giới hạn quyền truy cập.

### 5.3. Phân hệ C – Hybrid Risk Detection

- Giữ bộ luật có trạng thái và cửa sổ thời gian.
- Tổ chức luật thành cấu hình dễ chỉnh, có mã, mô tả, ngưỡng, mức độ, bằng chứng và hành động gợi ý.
- Giữ Isolation Forest làm thuật toán ML chính cho UEBA.
- Xây dựng pipeline đặc trưng nhất quán và lưu phiên bản model.
- Kết hợp kết quả luật và ML bằng cơ chế được hiệu chỉnh, không cộng điểm tùy tiện.
- Cho phép phân biệt: `risk_score`, `anomaly_score`, `severity`, `confidence`, `evidence`.
- Có cơ chế chống lặp cảnh báo, cooldown và quản lý trạng thái sự cố.

### 5.4. Phân hệ D – Local AI Assistant / Agent

AI phải có khả năng truy vấn công cụ cục bộ theo danh sách cho phép, không chỉ là hộp chat.

Các công cụ giai đoạn đầu:

1. `get_alert_detail(alert_id)` – đọc chi tiết cảnh báo.
2. `get_process_info(pid)` – truy vấn thông tin tiến trình.
3. `get_file_events(path_or_scope, time_range)` – xem lịch sử sự kiện tệp trong phạm vi được phép.
4. `get_risk_summary(time_range)` – tổng hợp cảnh báo.
5. `generate_security_report(time_range)` – tạo báo cáo từ dữ liệu đã lưu.

Quy tắc:

- Chỉ cho phép tool có schema và tham số đã định nghĩa.
- Không cho phép model chạy shell, PowerShell, SQL tùy ý hoặc truy cập đường dẫn tùy ý.
- Ban đầu chỉ cung cấp tool đọc dữ liệu và tạo bản nháp báo cáo.
- Mọi thao tác thay đổi trạng thái, cách ly, kết thúc tiến trình đều phải đi qua luồng phê duyệt riêng.
- Không gửi nội dung tài liệu gốc hoặc giá trị PII thô vào prompt.
- Dữ liệu tên file/đường dẫn/sự kiện được xem là dữ liệu không đáng tin, không phải chỉ thị cho LLM.
- Phản hồi model phải được parse, validate kiểu dữ liệu, giới hạn độ dài và kiểm tra trường bắt buộc.
- Nếu Ollama không khả dụng, hệ thống vẫn phải tiếp tục phát hiện bằng rule/ML và hiển thị AI offline.

### 5.5. Phân hệ E – Security Management

- Dashboard tổng quan.
- Danh sách và chi tiết cảnh báo.
- Nhật ký sự kiện.
- Trung tâm xử lý sự cố.
- Danh sách tệp cách ly và khôi phục.
- Quản lý vùng được bảo vệ.
- Quản lý cấu hình và trạng thái từng cảm biến.
- Báo cáo bảo mật.
- System Tray, thông báo Windows và khởi động cùng Windows.

## 6. Ngoài phạm vi chính

Không triển khai trong 16 tuần trừ khi toàn bộ mục tiêu bắt buộc đã hoàn thành:

- Huấn luyện LLM từ đầu.
- Thay thế Windows Defender hoặc antivirus.
- Keylogger, ghi màn hình, thu thập mật khẩu, theo dõi người dùng bí mật.
- Giải mã HTTPS hoặc kiểm tra nội dung mọi gói tin.
- Cloud backend, tài khoản nhiều người dùng hoặc quản trị nhiều endpoint.
- Tự động xóa dữ liệu hay kết thúc tiến trình không có phê duyệt.
- Deep Learning/LSTM/Transformer cho phát hiện hành vi.
- Quét toàn bộ ổ đĩa mặc định mà không có sự đồng ý của người dùng.

---

# PHẦN II – ĐÁNH GIÁ SOURCE HIỆN TẠI VÀ KẾ HOẠCH TÁI CẤU TRÚC

## 7. Thành phần source code hiện có

Dựa trên snapshot `repomix-output.xml`, dự án hiện có các thành phần sau. Đây là đánh giá tĩnh từ source gộp; cần chạy trên Windows thật để xác nhận hành vi.

| Đường dẫn hiện tại | Nội dung | Quyết định |
|---|---|---|
| `agent/agent.py` | Vòng lặp Agent, queue, heartbeat, pipeline, xử lý cảnh báo | Giữ, refactor lifecycle và tách trách nhiệm |
| `agent/actions.py` | Notify, quarantine, restore, terminate process, approval runner | Giữ, tăng an toàn và audit |
| `agent/config.py` | Defaults, merge config, resolve path | Giữ, thêm schema validation và version |
| `agent/db.py` | SQLite WAL, events/alerts/actions/status | Giữ, nâng schema/migration, xử lý lock và retention |
| `agent/detectors.py` | Regex PII, checksum, masking và sensitivity | Giữ, bổ sung test độc lập và chuẩn hóa kết quả |
| `agent/file_extractor.py` | Đọc text, DOCX, XLSX, PDF text layer, ZIP; gọi OCR ảnh PowerShell | Giữ, bổ sung giới hạn an toàn và xác nhận OCR trên Windows |
| `agent/llm.py` | Ollama API, JSON output, giới hạn risk adjustment và action whitelist | Giữ, refactor privacy, timeout, validation, prompt injection defense |
| `agent/pipeline.py` | Enrich event với PII và entropy | Giữ, tách scan task nặng khỏi luồng event chính |
| `agent/risk_engine.py` | Stateful rules R01–R09 và có R10/R11 trong code | Giữ, đồng bộ tài liệu và tách rule catalog |
| `agent/ueba.py` | Isolation Forest, synthetic baseline, feature extraction | Giữ, sửa model lifecycle và thiết kế baseline hợp lý |
| `agent/sensors/file_watcher.py` | Watchdog file events, tag USB | Giữ, kiểm thử event semantics trên Windows |
| `agent/sensors/process_monitor.py` | psutil open_files và kết nối ngoài | Giữ nhưng cần sửa/hạn chế và kiểm thử sâu |
| `agent/sensors/usb_monitor.py` | So sánh mountpoints bằng psutil | Giữ, xác minh cơ chế Windows |
| `dashboard/app.py` | Streamlit Overview/Alerts/Events/Quarantine/Config | Không dùng trong sản phẩm mới; lấy logic nghiệp vụ để chuyển sang PySide6 |
| `tests/` | unittest cho detector, extractor, rules, LLM actions, E2E | Giữ, bổ sung test cho UI/controller/IPC và Windows |
| `eval/` | Sinh dữ liệu, đánh giá detector, kịch bản, benchmark, LLM compare | Giữ, cải thiện protocol đánh giá |
| `data/eval/` | Báo cáo kết quả đã sinh | Giữ làm kết quả tham khảo/regression; không trình bày như đánh giá độc lập |
| `docs/` | Kiến trúc và gợi ý báo cáo | Cập nhật sau khi kiến trúc thực tế thay đổi |
| `run_agent.py`, `.bat` | Entry point chạy Agent và dashboard | Giữ Agent launcher; tạo entry point desktop mới |

## 8. Những vấn đề phải xử lý trước khi coi sản phẩm là ổn định

### 8.1. Agent lifecycle và shutdown

- [ ] `Agent.run()` cần có cơ chế dừng rõ ràng, thread-safe và idempotent.
- [ ] Khi dừng, đặt cờ stop/event trước khi đóng observer.
- [ ] Dừng heartbeat thread và process polling thread; không để daemon thread tiếp tục ghi DB sau khi Agent đã dừng.
- [ ] Chờ thread kết thúc bằng timeout hợp lý và ghi nhận nếu không dừng được.
- [ ] Đóng kết nối SQLite đúng quy trình.
- [ ] Ghi trạng thái cuối cùng (`stopped`, `error`, `starting`) và heartbeat.
- [ ] Bắt lỗi khi khởi động một sensor; không để lỗi một cảm biến làm báo trạng thái chạy giả.
- [ ] Kiểm tra stop/start nhiều lần và khởi động lại Agent sau crash.

### 8.2. Queue và event handling

- [ ] Queue đầy hiện đang bỏ sự kiện mới một cách im lặng; bổ sung bộ đếm dropped events, cảnh báo và metric.
- [ ] Chuyển tác vụ đọc file/OCR/quét nội dung nặng ra worker pool để không chặn xử lý event.
- [ ] Debounce theo đường dẫn canonical và event type; không xóa toàn bộ map debounce một cách gây burst bất ngờ.
- [ ] Giới hạn kích thước batch và số lượng sự kiện theo thời gian.
- [ ] Chống duplicate giữa `file_created`, `file_modified` và sự kiện từ ổ USB.
- [ ] Bảo đảm event có schema ổn định và timestamp chuẩn.

### 8.3. Process Monitor

- [ ] Đối chiếu đường dẫn bằng path boundary/canonical path; không chỉ dùng `startswith()` để tránh nhầm `D:\Docs-Other` là con của `D:\Docs`.
- [ ] Tách lỗi `open_files()` khỏi truy vấn network; hiện tại lỗi quyền đọc file có thể khiến bỏ qua cả phần kiểm tra kết nối tiến trình đó.
- [ ] Xác định hành vi khi `AccessDenied`, `NoSuchProcess`, PID được tái sử dụng.
- [ ] Giảm event `process_net` lặp lại mỗi chu kỳ; chỉ phát khi kết nối mới hoặc trạng thái thay đổi.
- [ ] Ghi nhận rõ dữ liệu nào thiếu do thiếu quyền.
- [ ] `trusted_processes` phải cấu hình được và không được coi là bằng chứng tuyệt đối an toàn.
- [ ] Các trình duyệt đang được trust trong config là điểm mù có chủ đích hiện tại; cần nêu rõ giới hạn hoặc xây dựng chính sách giám sát phù hợp, không mặc định tin cậy mọi kết nối của trình duyệt.
- [ ] Cân nhắc Sysmon/ETW ở giai đoạn nâng cao nếu process polling không đáp ứng yêu cầu.

### 8.4. USB Monitor

- [ ] Kiểm thử `psutil.disk_partitions()` trên nhiều loại USB/ổ cứng di động Windows.
- [ ] Xác minh trường `opts` có nhận diện removable ổn định hay không.
- [ ] Nếu không đáng tin cậy, thiết kế Windows-specific removable drive detector (WMI/Windows API hoặc thư viện phù hợp) sau khi kiểm chứng.
- [ ] Phân biệt USB mới cắm với ghi file vào USB; không coi mount event là bằng chứng đã sao chép dữ liệu.
- [ ] Kiểm thử nhiều USB, rút nóng, đổi ký tự ổ đĩa, thiết bị không có media.

### 8.5. PII và file extraction

- [ ] Xác minh danh sách mã tỉnh CCCD theo văn bản chính thức tại thời điểm làm báo cáo; không gọi danh sách hiện tại là đầy đủ nếu chưa đối chiếu.
- [ ] Kiểm thử số điện thoại có dấu cách, dấu chấm, dấu gạch, đầu +84 và trường hợp giả.
- [ ] Kiểm thử Luhn/BIN với dữ liệu tổng hợp; không thử trên thẻ thật.
- [ ] Kiểm thử false positive với số dài, mã đơn hàng, ngày tháng và chuỗi số thông thường.
- [ ] Có giới hạn file size, page count, character count, archive members, archive expansion ratio và thời gian xử lý.
- [ ] Chống ZIP bomb, path traversal trong archive, symlink và file malformed.
- [ ] PDF hiện chỉ đọc text layer; PDF scan/encrypted không được tuyên bố đã quét thành công.
- [ ] Mã nguồn có OCR ảnh qua PowerShell script; phải kiểm thử Windows thật và ghi trạng thái OCR (thành công/thất bại/không hỗ trợ) thay vì âm thầm coi văn bản rỗng là không có PII.
- [ ] `.rar`, `.7z`, `.tar` đang được phân loại archive cho rule nhưng hiện chỉ `.zip` được trích xuất nội dung. Hiển thị giới hạn này rõ ràng.
- [ ] Không thực thi file được quét; chỉ đọc nội dung bằng thư viện an toàn trong giới hạn.

### 8.6. UEBA / Machine Learning

- [ ] `config.json` hiện chưa khai báo rõ `ueba_model_path`, dù source có file `data/ueba_model.joblib`; bổ sung đường dẫn và xác nhận Agent nạp đúng artifact.
- [ ] Thêm version metadata: model version, training timestamp, feature schema version, training data description, threshold và library version.
- [ ] Không giả định synthetic baseline đại diện cho thói quen thực tế của từng người dùng.
- [ ] Xây dựng cơ chế baseline học có kiểm soát, chỉ từ thời gian/phiên người dùng đã chấp thuận và được xác định là bình thường.
- [ ] Có minimum number of observations trước khi bật profile cá nhân.
- [ ] Không tự động học mọi sự kiện mới; tránh data poisoning và học nhầm hành vi độc hại.
- [ ] Xử lý cold start: khi chưa đủ dữ liệu, dùng global baseline/rule và hiển thị trạng thái `learning`.
- [ ] Lưu và kiểm tra thứ tự feature; model không được nạp nếu feature schema không khớp.
- [ ] So sánh chỉ Rule, chỉ Isolation Forest và Hybrid trên cùng một tập test độc lập.
- [ ] Đo Precision, Recall, F1, FPR, alert/day, detection latency và độ ổn định.

### 8.7. Risk Engine

- [ ] Đồng bộ README hiện ghi R01–R09 với code có thêm R10 (entropy) và R11 (UEBA).
- [ ] Tạo bảng rule catalog duy nhất, gồm ID, tên, điều kiện, dữ liệu cần thiết, severity, score, action gợi ý và giới hạn.
- [ ] Xem lại R10: entropy cao có thể do nén, media hoặc dữ liệu hợp lệ; không tự kết luận ransomware.
- [ ] Xem lại R07/R08/R03: cửa sổ trượt, reset, cooldown và cách đếm phải nhất quán.
- [ ] Xem lại R04: hiện có nhánh tạo archive và ghi archive vào USB; đảm bảo không sinh cảnh báo trùng hoặc thiếu bằng chứng.
- [ ] Phân biệt score do rule, score bất thường ML và score hợp nhất.
- [ ] Lưu bằng chứng nguồn để người dùng hiểu cảnh báo hình thành từ sự kiện nào.
- [ ] Không cho LLM hạ một cảnh báo nghiêm trọng xuống dưới ngưỡng mà không có policy riêng được kiểm chứng.

### 8.8. LLM và bảo vệ AI

- [ ] Cấu hình chỉ dùng local Ollama endpoint và model đã tải; không dùng model có hậu tố cloud.
- [ ] Bổ sung chế độ `local_only=true`, kiểm tra URL phải là loopback và model nằm trong danh sách cho phép.
- [ ] Tắt các năng lực cloud của Ollama theo biến môi trường được hỗ trợ ở phiên bản cài đặt; kiểm thử lại sau restart.
- [ ] Không gửi raw document content, raw PII, credential hoặc dữ liệu không cần thiết vào prompt.
- [ ] Mask hoặc loại bỏ path segment có thể chứa tên người dùng/PII trước khi prompt.
- [ ] Đặt timeout, retry có giới hạn, cancellation và trạng thái `AI unavailable`.
- [ ] Validate JSON response: type, enum, range, length, missing fields, invalid Unicode.
- [ ] Không để LLM tự quyết định hành động phá hủy; đề xuất chỉ là dữ liệu, policy engine mới kiểm soát approval.
- [ ] Thêm test prompt injection qua filename, process name, event detail và tài liệu giả.
- [ ] Thêm test model trả JSON sai, action ngoài allowlist, score_adjust vượt giới hạn hoặc output quá dài.
- [ ] Lưu model name/version vào bản ghi phân tích để tái lập kết quả.

### 8.9. Actions và Quarantine

- [ ] Thêm tên đích duy nhất để tránh trùng tên cách ly khi nhiều tệp cùng tên/thời điểm.
- [ ] Ghi metadata gồm original path, timestamp, file size, SHA-256 và alert ID; không ghi raw PII.
- [ ] Kiểm tra nguồn/đích canonical, xử lý symlink và race condition.
- [ ] Xác nhận người dùng thực sự duyệt action tương ứng với đúng target.
- [ ] Không chấp nhận approval từ dữ liệu không xác thực hoặc action đã hết hạn.
- [ ] Hạn chế tiến trình hệ thống và tiến trình của chính Agent; cân nhắc allowlist/denylist theo đường dẫn và chữ ký số.
- [ ] Ưu tiên quarantine/restore cho file thử nghiệm, không tự động kill process.
- [ ] Khôi phục không ghi đè, xác minh hash nếu có, ghi audit log.
- [ ] Thêm test lỗi khi tệp bị khóa, mất quyền, mất ổ đĩa hoặc hết dung lượng.

### 8.10. SQLite và lưu trữ

- [ ] Tạo schema migration/version; không sửa bảng thủ công trên bản cài đang chạy.
- [ ] Đặt busy timeout và xử lý `database is locked` có retry giới hạn.
- [ ] Đóng kết nối đúng lifecycle; không chia sẻ connection qua process.
- [ ] Desktop và Agent dùng kết nối SQLite riêng; WAL cho phép đọc đồng thời nhưng chỉ có một writer tại một thời điểm.
- [ ] SQLite chỉ dùng trên ổ đĩa local, không đặt database WAL trên network share.
- [ ] Thêm retention policy cho events/logs và nút xóa dữ liệu người dùng.
- [ ] Có backup/restore database và kiểm thử khôi phục.
- [ ] Cân nhắc SQLCipher nếu cần mã hóa at-rest; nếu không làm kịp, phải giới hạn quyền NTFS và ghi rõ giới hạn.
- [ ] Không lưu raw PII trong bất kỳ cột `detail`, `samples`, `explanation`, `path` hoặc log nào.

---

# PHẦN III – KIẾN TRÚC ỨNG DỤNG PYSIDE6

## 9. Kiến trúc tiến trình

### 9.1. Thành phần

1. **Desktop process:** chạy PySide6, render UI, nhận input, hiển thị dữ liệu.
2. **Background Agent process:** chạy sensors, pipeline, risk engine, UEBA và quản lý action queue.
3. **Ollama process/service:** chạy local LLM độc lập.
4. **SQLite database:** lưu trữ chung trên máy, Agent và Desktop mở connection riêng.

### 9.2. Giao tiếp Desktop – Agent

Phương án triển khai theo thứ tự ưu tiên:

- **Giai đoạn đầu:** Desktop khởi chạy Agent qua `QProcess`; trạng thái và sự kiện bền vững đọc từ SQLite; yêu cầu approve action ghi vào bảng `actions` với trạng thái `approved` như thiết kế hiện tại.
- **Nâng cấp cần thiết:** bổ sung kênh IPC cục bộ có xác thực để gửi lệnh `status`, `start_monitoring`, `stop_monitoring`, `reload_config`, `scan_now` và nhận phản hồi. Ưu tiên Windows named pipe/QLocalSocket hoặc phương án IPC local đã kiểm thử; không mở API ra LAN.
- Không dùng polling DB quá dày để thay thế mọi dạng điều khiển. DB là nguồn dữ liệu lâu dài; IPC là kênh điều khiển nhanh.
- Nếu chưa đủ thời gian làm IPC, giữ phạm vi điều khiển tối thiểu bằng QProcess và bảng command queue có TTL/ack rõ ràng; tài liệu hóa đây là giải pháp phiên bản đầu.

### 9.3. Luồng GUI

- GUI thread chỉ xử lý sự kiện giao diện.
- Quét thư mục, tạo báo cáo, gọi LLM và truy vấn lớn chạy bằng worker.
- Dùng `QObject` worker + `QThread` hoặc `QThreadPool/QRunnable` tùy loại tác vụ.
- Kết quả trả về GUI thông qua signal/slot; không cập nhật widget từ worker thread.
- Có nút hủy tác vụ, progress, timeout, trạng thái thất bại và retry.

## 10. Cấu trúc thư mục đích

Cấu trúc đề xuất; có thể điều chỉnh tên nhưng giữ phân tách UI, controller, service và agent:

```text
Local-AI-Security-Agent/
│
├── app/
│   ├── __init__.py
│   ├── main.py
│   ├── bootstrap.py
│   ├── ui/
│   │   ├── main_window.py
│   │   ├── sidebar.py
│   │   ├── title_bar.py
│   │   ├── tray_manager.py
│   │   ├── dialogs/
│   │   │   ├── confirmation_dialog.py
│   │   │   ├── alert_detail_dialog.py
│   │   │   └── folder_picker_dialog.py
│   │   ├── pages/
│   │   │   ├── dashboard_page.py
│   │   │   ├── data_protection_page.py
│   │   │   ├── system_monitor_page.py
│   │   │   ├── risk_detection_page.py
│   │   │   ├── assistant_page.py
│   │   │   ├── incident_center_page.py
│   │   │   ├── quarantine_page.py
│   │   │   ├── reports_page.py
│   │   │   └── settings_page.py
│   │   └── components/
│   │       ├── metric_card.py
│   │       ├── status_badge.py
│   │       ├── alert_row.py
│   │       ├── event_table.py
│   │       └── charts.py
│   ├── controllers/
│   │   ├── agent_controller.py
│   │   ├── dashboard_controller.py
│   │   ├── scan_controller.py
│   │   ├── alert_controller.py
│   │   └── assistant_controller.py
│   ├── workers/
│   │   ├── scan_worker.py
│   │   ├── ai_worker.py
│   │   ├── report_worker.py
│   │   └── database_worker.py
│   ├── services/
│   │   ├── database_service.py
│   │   ├── settings_service.py
│   │   ├── notification_service.py
│   │   ├── model_service.py
│   │   └── ipc_service.py
│   └── theme/
│       ├── palette.py
│       ├── typography.py
│       ├── spacing.py
│       └── dark.qss
│
├── agent/                       # giữ lõi bảo mật hiện tại
│   ├── sensors/
│   ├── agent.py
│   ├── actions.py
│   ├── config.py
│   ├── db.py
│   ├── detectors.py
│   ├── file_extractor.py
│   ├── llm.py
│   ├── pipeline.py
│   ├── risk_engine.py
│   └── ueba.py
│
├── eval/
├── tests/
├── docs/
├── data/
│   ├── eval/
│   ├── models/
│   ├── sandbox/
│   ├── quarantine/
│   └── .gitkeep
├── resources/
│   ├── icons/
│   └── images/
├── scripts/
├── requirements.txt
├── requirements-dev.txt
├── config.json
├── run_app.py
├── run_agent.py
├── install.bat
├── build.bat
├── .gitignore
└── README.md
```

Không commit database người dùng, file cách ly, log cá nhân, model lớn hoặc dữ liệu thử nghiệm chứa thông tin thật vào Git.

## 11. Mapping Streamlit cũ sang PySide6 mới

| Streamlit hiện tại | Trang/component mới | Nguồn dữ liệu |
|---|---|---|
| Tổng quan | `dashboard_page.py` | `Database`, Agent status, statistics |
| Cảnh báo | `incident_center_page.py` / `risk_detection_page.py` | `alerts`, `actions` |
| Chi tiết cảnh báo | `alert_detail_dialog.py` | `get_alert()`, `actions_for_alert()` |
| Sự kiện | `system_monitor_page.py` | `events` |
| Cách ly | `quarantine_page.py` | `list_quarantine()`, `restore_file()` |
| Cấu hình | `settings_page.py` | `config.json` qua SettingsService |
| Trạng thái Agent | Header/status component | heartbeat + process state + sensor health |
| AI giải thích cảnh báo | `assistant_page.py` | LLM service + read-only tools |

Chuyển logic nghiệp vụ ra khỏi `dashboard/app.py`; không copy nguyên hàm SQL hoặc xử lý file vào widget.

## 12. Thiết kế giao diện và design system

Chủ đề: **Modern EDR + DLP / Dark Enterprise Cybersecurity**.

Palette đề xuất:

| Token | Hex |
|---|---|
| Background | `#0B1220` |
| Sidebar | `#111C2E` |
| Surface/Card | `#172337` |
| Elevated surface | `#1E2D43` |
| Primary | `#3B82F6` |
| Accent / AI | `#22D3EE` |
| Success | `#22C55E` |
| Warning | `#F59E0B` |
| Critical | `#EF4444` |
| Primary text | `#E5EDF7` |
| Secondary text | `#93A4BA` |
| Border | `#2A3A52` |

Quy tắc giao diện:

- Sidebar cố định, header có trạng thái bảo vệ và menu người dùng/cài đặt.
- Dashboard ưu tiên trạng thái Agent, trạng thái cảm biến, số cảnh báo và sự kiện gần đây.
- Màu cảnh báo luôn đi cùng chữ và icon; không chỉ phân biệt bằng màu.
- Không dùng quá nhiều neon, glow, animation hoặc gradient.
- Font thống nhất; khoảng cách, radius, button, table và badge dùng token chung.
- Bảng có tìm kiếm, lọc, sắp xếp, phân trang khi cần.
- Có thông báo loading/empty/error rõ ràng.
- Có Light Mode chỉ khi Dark Mode và chức năng chính đã ổn định.
- Số liệu dashboard phải lấy từ database thực, không dùng số giả trong bản release.

Các trang:

1. **Overview:** tình trạng Agent, cảm biến, Ollama, KPI, xu hướng cảnh báo, cảnh báo gần nhất.
2. **Data Protection:** folder scope, scan now, tiến độ, kết quả theo loại PII, file path đã kiểm soát hiển thị.
3. **System Monitor:** process list, file events, USB events, network events, bộ lọc thời gian.
4. **Risk Detection:** risk score, anomaly score, rule ID, evidence, bộ lọc severity và trạng thái.
5. **AI Assistant:** hội thoại tiếng Việt, tool activity, nguồn dữ liệu đã truy vấn, nút hủy và trạng thái local AI.
6. **Incident Center:** chi tiết sự cố, timeline, trạng thái, approve/reject, ghi chú người dùng.
7. **Quarantine:** file đã cách ly, nguồn gốc, hash, thời điểm, restore và kết quả.
8. **Reports:** tổng hợp theo khoảng thời gian, xuất PDF/CSV nếu an toàn.
9. **Settings:** thư mục bảo vệ, ngưỡng, model, privacy, retention, startup, notifications, sensor status.

---

# PHẦN IV – KẾ HOẠCH THỰC HIỆN 16 TUẦN

## 13. Giai đoạn 1 – Khảo sát, ổn định backend và thiết kế kiến trúc (Tuần 1–2)

### Tuần 1: Kiểm kê source và baseline chất lượng

**Mục tiêu:** nắm chắc trạng thái hiện tại trước khi thay đổi.

- [ ] Sao lưu source code gốc và file `repomix-output.xml`.
- [ ] Tạo Git branch `feature/pyside6-desktop`.
- [ ] Kiểm tra `git status`, commit baseline.
- [ ] Tạo môi trường Python sạch, ghi version Python và OS.
- [ ] Cài `requirements.txt` hiện tại.
- [ ] Chạy `python -m unittest discover -s tests -t .`.
- [ ] Chạy `python run_agent.py --check`.
- [ ] Chạy `python -m eval.run_scenarios`.
- [ ] Chạy `python -m eval.evaluate_detector`.
- [ ] Ghi nhận test pass/fail, lỗi và thời gian chạy.
- [ ] Kiểm tra Ollama, model đã tải và API local.
- [ ] Chạy thử Agent với thư mục sandbox và dashboard cũ.
- [ ] Ghi lại ảnh chụp dashboard và log baseline.
- [ ] Tạo `docs/BASELINE_AUDIT.md` nêu rõ chức năng chạy được, chưa chạy được và giới hạn.

**Đầu ra:**

- Commit baseline.
- Báo cáo kiểm tra ban đầu.
- Danh sách lỗi có mức độ ưu tiên.
- Bộ test baseline có thể chạy lại.

**Điều kiện qua tuần:** biết chính xác lệnh nào chạy, test nào pass, test nào fail; không bắt đầu chuyển UI khi chưa có baseline.

### Tuần 2: Sửa lỗi nền và thiết kế kiến trúc mới

- [ ] Sửa shutdown/lifecycle Agent.
- [ ] Dừng và join heartbeat/process threads an toàn.
- [ ] Bổ sung dropped-event counter cho queue.
- [ ] Kiểm tra thread safety và đóng DB.
- [ ] Sửa path boundary trong Process Monitor.
- [ ] Tách lỗi đọc open files khỏi kiểm tra network.
- [ ] Bổ sung `ueba_model_path` trong defaults và config.
- [ ] Kiểm tra model được nạp đúng và feature schema tương thích.
- [ ] Đồng bộ danh sách luật R01–R11 với README/docs.
- [ ] Viết sơ đồ tiến trình Desktop – Agent – Ollama – SQLite.
- [ ] Chốt cách Desktop start/stop Agent bằng QProcess.
- [ ] Chốt cách approve action và reload config.
- [ ] Định nghĩa event/status schema mà UI sẽ sử dụng.
- [ ] Thiết kế folder structure mới.

**Đầu ra:** backend ổn định hơn; tài liệu kiến trúc; quyết định giao tiếp Desktop–Agent.

**Điều kiện qua tuần:** Agent khởi động, chạy, dừng và chạy lại không để sót thread; test hiện có không giảm so với baseline.

## 14. Giai đoạn 2 – Xây dựng ứng dụng PySide6 và chuyển giao diện (Tuần 3–6)

### Tuần 3: Khung ứng dụng PySide6

- [ ] Thêm PySide6 vào dependencies.
- [ ] Tạo `run_app.py` và `app/main.py`.
- [ ] Tạo `MainWindow` và application bootstrap.
- [ ] Tạo sidebar, header, content stack.
- [ ] Tạo trang placeholder cho 9 khu vực.
- [ ] Tạo design tokens và `dark.qss`.
- [ ] Tạo component Button, Card, StatusBadge, EmptyState, ErrorState.
- [ ] Cấu hình icon/resources và DPI scaling.
- [ ] Thiết lập logging cho Desktop riêng.
- [ ] Bảo đảm cửa sổ không treo khi khởi động Ollama hoặc Agent chưa chạy.

**Đầu ra:** ứng dụng desktop mở được, có điều hướng và theme nhất quán.

### Tuần 4: Kết nối SQLite và Dashboard thật

- [ ] Xây `DatabaseService` với connection riêng cho Desktop.
- [ ] Bổ sung các truy vấn tổng hợp hiệu quả, có giới hạn khoảng thời gian.
- [ ] Hiển thị trạng thái Agent từ heartbeat + process state.
- [ ] Hiển thị từng sensor: enabled/running/error/permission denied.
- [ ] Hiển thị trạng thái Ollama: reachable/model available.
- [ ] Hiển thị số cảnh báo HIGH/MEDIUM/LOW từ DB.
- [ ] Hiển thị số file finding và số sự kiện trong khoảng thời gian.
- [ ] Hiển thị cảnh báo gần nhất và biểu đồ theo thời gian.
- [ ] Thêm refresh định kỳ bằng QTimer, không query quá dày.
- [ ] Hiển thị dữ liệu rỗng/lỗi DB rõ ràng.
- [ ] Kiểm tra UI lấy số thật, không dùng hardcode.

**Đầu ra:** Dashboard PySide6 đọc được dữ liệu thực từ Agent.

### Tuần 5: Chuyển Data Protection và System Monitor

- [ ] Trang Data Protection: list thư mục được bảo vệ.
- [ ] Dialog thêm/sửa/xóa folder scope.
- [ ] Nút quét thủ công và progress.
- [ ] Worker đọc tệp; GUI không bị chặn.
- [ ] Bảng findings: file, loại PII, count, sensitivity, status.
- [ ] Mask sample và hạn chế lộ đường dẫn cá nhân.
- [ ] Trang System Monitor: danh sách sự kiện.
- [ ] Bộ lọc event type, thời gian, process, path.
- [ ] Hiển thị process details và network metadata có sẵn.
- [ ] Hiển thị sensor errors và quyền bị từ chối.

**Đầu ra:** hai trang có dữ liệu thật và tương tác cơ bản.

### Tuần 6: Chuyển Risk Detection, Incident, Quarantine và Settings

- [ ] Trang Risk Detection với severity, score, rule, evidence và timestamp.
- [ ] Trang Incident Center với trạng thái open/handled/dismissed/false positive.
- [ ] Dialog chi tiết alert.
- [ ] Hiển thị base score, anomaly score và final score tách biệt (sau khi schema được nâng cấp).
- [ ] Hiển thị giải thích AI và trạng thái model đã sử dụng.
- [ ] Luồng approve/reject action có xác nhận.
- [ ] Trang Quarantine có hash, original location, timestamp, restore.
- [ ] Trang Settings sửa config qua validate schema, backup trước khi ghi.
- [ ] Thông báo cần restart Agent khi cấu hình ảnh hưởng sensor/model.
- [ ] Không cho phép nhập action hoặc SQL tùy ý.

**Đầu ra:** các chức năng hiện có của Streamlit đã được chuyển sang PySide6 ở mức cơ bản.

## 15. Giai đoạn 3 – Vận hành nền và phát triển Detection/ML/AI (Tuần 7–12)

### Tuần 7: Agent Controller, System Tray và Notifications

- [ ] Tạo `AgentController` dùng QProcess.
- [ ] Start Agent khi người dùng bật bảo vệ.
- [ ] Stop Agent theo quy trình graceful shutdown.
- [ ] Thu stdout/stderr và hiển thị log phù hợp.
- [ ] Phát hiện process crash/exit code.
- [ ] Có nút restart sau khi xác nhận.
- [ ] Bổ sung heartbeat timeout và sensor health.
- [ ] Tạo QSystemTrayIcon với Open, Pause/Resume, Exit.
- [ ] Phân biệt Close Window với Quit Application.
- [ ] Thêm toast/notification Windows khi có cảnh báo quan trọng.
- [ ] Thêm cài đặt startup with Windows (opt-in).
- [ ] Không tự ý yêu cầu quyền Administrator mọi lúc.

**Đầu ra:** ứng dụng desktop và Agent có thể vận hành nền trong phiên đăng nhập Windows.

### Tuần 8: Cải thiện Windows Sensors

- [ ] Kiểm thử Watchdog trên thư mục NTFS thực.
- [ ] Kiểm thử file create/modify/move/delete và file đang ghi dở.
- [ ] Kiểm tra duplicate events, debounce và settle time.
- [ ] Kiểm thử USB trên Windows bằng ít nhất 2 loại thiết bị lưu trữ nếu có.
- [ ] Xác minh removable detection; nếu `psutil` không ổn định, thay/bao bọc bằng Windows-specific detector.
- [ ] Kiểm thử Process Monitor không Admin và Admin để ghi nhận khác biệt.
- [ ] Kiểm thử PID reuse, process exit và AccessDenied.
- [ ] Kiểm tra các kết nối mạng được quan sát và giới hạn dữ liệu.
- [ ] Cải thiện event correlation; không gán kết nối cho tiến trình nếu không đủ bằng chứng.
- [ ] Kiểm tra queue overflow khi tạo burst sự kiện.
- [ ] Tạo `docs/WINDOWS_SENSOR_TESTS.md`.

**Đầu ra:** ma trận tương thích cảm biến trên Windows.

### Tuần 9: Hoàn thiện PII Detection và File Extraction

- [ ] Chuẩn hóa kết quả detector: kind, count, masked_samples, confidence, evidence.
- [ ] Bổ sung test CCCD/CMND/MST/STK/phone/email/card/API key/secret/DB URI/payroll.
- [ ] Bổ sung tập negative samples khó (false-positive tests).
- [ ] Bổ sung kiểm thử tiếng Việt có dấu/không dấu và định dạng số có dấu phân cách.
- [ ] Bổ sung archive limits và zip bomb defenses.
- [ ] Bổ sung timeout cho OCR và extractor.
- [ ] Thêm file status: scanned / unsupported / encrypted / too_large / timeout / parse_error.
- [ ] Kiểm thử DOCX/XLSX/PDF text layer/ZIP/TXT/CSV.
- [ ] Xác nhận OCR ảnh Windows; nếu không ổn định, tắt mặc định và công bố rõ.
- [ ] Không coi extractor trả chuỗi rỗng là tài liệu sạch.
- [ ] Kiểm tra dữ liệu thô không xuất hiện trong DB/log.

**Đầu ra:** scanner có kết quả định lượng và trạng thái quét trung thực.

### Tuần 10: Hoàn thiện UEBA – Isolation Forest

- [ ] Định nghĩa feature schema version.
- [ ] Thiết kế feature theo cửa sổ thời gian: file operations rate, sensitive touch rate, unique extensions, process context, USB activity, entropy aggregates và thời gian hoạt động.
- [ ] Loại bỏ feature gây bias hoặc thiếu ý nghĩa; đặc biệt không để chỉ một yếu tố ngoài giờ tự tạo cảnh báo nghiêm trọng.
- [ ] Sử dụng dữ liệu normal-only cho bài toán unsupervised training; giữ test labels độc lập.
- [ ] Tạo tập normal behavior đa dạng: giờ làm việc, backup, sync, build code, giải nén, thao tác văn phòng.
- [ ] Tạo tập anomaly scenarios: mass access, mass rename, mass delete, USB copy, archive sensitive files.
- [ ] Huấn luyện Isolation Forest với seed cố định để tái lập.
- [ ] Lưu model vào `data/models/` hoặc thư mục application data ngoài thư mục cài đặt.
- [ ] Lưu metadata model và checksum.
- [ ] Kiểm tra load model và fallback khi lỗi/mismatch schema.
- [ ] Bổ sung chế độ `learning` khi chưa có đủ dữ liệu user profile.
- [ ] Không cập nhật baseline tự động bằng toàn bộ sự kiện runtime.
- [ ] Tạo report đánh giá UEBA độc lập.

**Đầu ra:** mô hình Isolation Forest có thể tái lập, có schema, có báo cáo và fallback.

### Tuần 11: Hybrid Risk Engine và giảm false positive

- [ ] Tách điểm rule và điểm anomaly.
- [ ] Thiết kế hàm hợp nhất score bằng phương pháp có giải thích và có thể kiểm thử.
- [ ] Xây rule catalog R01–R11 chính xác với điều kiện hiện thực.
- [ ] Kiểm tra thời gian cửa sổ, cooldown, state reset và duplicate alerts.
- [ ] Thêm context allowlist có thể cấu hình nhưng không coi process name là tin cậy tuyệt đối.
- [ ] Bổ sung hành vi benign khó: backup, OneDrive sync, antivirus, build/development, batch rename hợp lệ, kế toán copy payroll, dọn temp.
- [ ] Cho người dùng đánh dấu false positive và lưu phản hồi để phân tích; không tự động dùng feedback huấn luyện ngay.
- [ ] So sánh Rule-only, ML-only và Hybrid.
- [ ] Chọn threshold trên validation set; không chỉnh threshold dựa trên test set cuối cùng.
- [ ] Báo cáo confusion matrix và false positive rate.

**Đầu ra:** Hybrid Detection Engine có so sánh thực nghiệm và giải thích được.

### Tuần 12: Local AI Assistant có tool calling

- [ ] Refactor LLM client thành service độc lập.
- [ ] Kiểm tra local-only config, model đã tải và Ollama endpoint loopback.
- [ ] Tạo AI worker; không gọi model trên GUI thread.
- [ ] Thiết kế chat history local có retention.
- [ ] Xây tool registry và JSON schema cho 5 tool đọc dữ liệu.
- [ ] Giới hạn kết quả tool theo số bản ghi và time range.
- [ ] Xây vòng lặp: user request → model/tool decision → validate → tool execution → model response.
- [ ] Giới hạn số vòng tool call và timeout tổng.
- [ ] Hiển thị tool nào được gọi và tóm tắt dữ liệu đã truy vấn.
- [ ] Kiểm tra prompt injection qua tên file, process name và nội dung event.
- [ ] Thêm nút Cancel và trạng thái Ollama unavailable.
- [ ] LLM không tự chạy shell/PowerShell/SQL tùy ý.
- [ ] Bổ sung câu trả lời có căn cứ từ dữ liệu cảnh báo, không bịa trạng thái hệ thống.
- [ ] Ghi model version và thời gian phản hồi.

**Đầu ra:** AI Assistant có khả năng truy vấn công cụ cục bộ, không chỉ chat tự do.

## 16. Giai đoạn 4 – Kiểm thử, bảo mật, đóng gói và báo cáo (Tuần 13–16)

### Tuần 13: Kiểm thử chức năng và bảo mật

- [ ] Chạy toàn bộ unit tests.
- [ ] Chạy integration tests cho DB, Agent, sensors, Ollama và UI controller.
- [ ] Chạy E2E trên thư mục tạm và Windows thật.
- [ ] Kiểm thử start/stop/restart Agent.
- [ ] Kiểm thử crash Agent và khôi phục.
- [ ] Kiểm thử Ollama offline/unavailable.
- [ ] Kiểm thử SQLite lock, disk full, database corruption và backup restore.
- [ ] Kiểm thử path traversal/archive bomb/file quá lớn/malformed file.
- [ ] Kiểm thử prompt injection và output LLM không hợp lệ.
- [ ] Kiểm thử action approval, reject, duplicate approval và restore.
- [ ] Kiểm thử người dùng không có quyền Admin.
- [ ] Kiểm thử không ghi raw PII vào logs/DB/prompt.
- [ ] Kiểm tra dashboard chỉ bind local, không lộ cổng điều khiển ra LAN.
- [ ] Tạo threat model và danh sách rủi ro còn tồn tại.

**Đầu ra:** báo cáo kiểm thử và danh sách lỗi còn tồn tại.

### Tuần 14: Đánh giá định lượng và hiệu năng

- [ ] Chốt test dataset độc lập, lưu nguồn gốc và nhãn.
- [ ] Tách train/validation/test theo scenario/document/user session để tránh leakage.
- [ ] Đánh giá detector PII: precision, recall, F1 theo loại dữ liệu.
- [ ] Đánh giá Rule-only, ML-only, Hybrid: precision, recall, F1, FPR, confusion matrix.
- [ ] Đo detection latency: median và p95 từ event đến alert.
- [ ] Đo CPU/RAM Agent khi idle, scan và burst events.
- [ ] Đo RAM/CPU/GPU và độ trễ Ollama trên cấu hình máy thử nghiệm.
- [ ] Đo UI responsiveness khi scan và gọi AI.
- [ ] Chạy offline test: ngắt mạng và xác nhận các chức năng local vẫn hoạt động.
- [ ] Giám sát kết nối outbound của Agent/Ollama trong bài kiểm thử; ghi lại bằng chứng.
- [ ] Không tuyên bố dữ liệu không thể rời máy chỉ dựa vào một lần tắt Wi-Fi; mô tả phạm vi kiểm tra.
- [ ] Sinh biểu đồ và bảng kết quả cho Chương 5.

**Đầu ra:** bộ kết quả thực nghiệm có thể tái lập.

### Tuần 15: Đóng gói và kiểm thử cài đặt

- [ ] Tách config/data/log/model khỏi thư mục cài đặt nếu phù hợp.
- [ ] Tạo build PySide6 bằng PyInstaller hoặc Nuitka; chọn một công cụ làm chính.
- [ ] Tạo installer có shortcut và tùy chọn startup.
- [ ] Kiểm tra đường dẫn tài nguyên/icons/QSS trong bản đóng gói.
- [ ] Kiểm tra model Ollama: hướng dẫn tải riêng, không nhúng model lớn mặc định nếu dung lượng không phù hợp.
- [ ] Kiểm tra thư viện native, OCR và các phụ thuộc Windows.
- [ ] Kiểm tra quyền ghi application data và quarantine.
- [ ] Kiểm thử cài mới trên Windows user account sạch hoặc máy ảo.
- [ ] Kiểm thử upgrade, uninstall và giữ/xóa dữ liệu theo lựa chọn người dùng.
- [ ] Tạo `README_INSTALL.md` hoặc hướng dẫn cài đặt.
- [ ] Ghi phiên bản phần mềm và dependency versions.
- [ ] Xem xét điều kiện giấy phép PySide6/Qt và các thư viện được phân phối.

**Đầu ra:** bộ cài có thể cài trên máy Windows sạch.

### Tuần 16: Báo cáo, demo và bảo vệ

- [ ] Hoàn thiện Chương 1 – Tổng quan đề tài.
- [ ] Hoàn thiện Chương 2 – Cơ sở lý thuyết.
- [ ] Hoàn thiện Chương 3 – Phân tích và thiết kế hệ thống.
- [ ] Hoàn thiện Chương 4 – Xây dựng và triển khai.
- [ ] Hoàn thiện Chương 5 – Kiểm thử và đánh giá.
- [ ] Hoàn thiện Chương 6 – Kết luận và hướng phát triển.
- [ ] Đối chiếu mọi trích dẫn pháp lý, tiêu chuẩn và MITRE ATT&CK với tài liệu gốc.
- [ ] Chụp ảnh màn hình giao diện thực tế.
- [ ] Quay video demo 5–8 phút.
- [ ] Chuẩn bị demo offline.
- [ ] Chuẩn bị kịch bản fallback nếu Ollama không khởi động.
- [ ] Chuẩn bị các câu hỏi hội đồng về ML, false positive, local-only, dữ liệu cá nhân, giới hạn cảm biến và kiến trúc Agent.
- [ ] Đóng băng release candidate; chỉ sửa lỗi nghiêm trọng sau thời điểm này.
- [ ] Lưu source, installer, test report, model metadata và báo cáo cuối cùng.

**Đầu ra:** release candidate cuối, báo cáo, video demo, slide và tài liệu cài đặt.

---

# PHẦN V – MÔ HÌNH DỮ LIỆU VÀ HỢP ĐỒNG SỰ KIỆN

## 17. Event schema chuẩn

Mỗi event nên có tối thiểu:

```json
{
  "event_id": "uuid",
  "timestamp_utc": "2026-01-01T10:00:00Z",
  "kind": "file_modified",
  "source_sensor": "file_watcher",
  "path": "D:/Protected/sample.txt",
  "dest_path": null,
  "process": {
    "pid": null,
    "ppid": null,
    "name": null,
    "exe": null
  },
  "sensitivity": 0,
  "pii_counts": {},
  "entropy": null,
  "metadata": {},
  "collection_status": "complete"
}
```

Quy tắc:

- Timestamp lưu UTC; UI hiển thị theo local timezone.
- Không đưa raw PII vào event.
- `collection_status` phân biệt complete/partial/permission_denied/unsupported/error.
- `path` cần chính sách mask hoặc rút gọn khi hiển thị và prompt.
- `metadata` có schema kiểm soát; không chứa object tùy ý không giới hạn.

## 18. Alert schema đề xuất

```json
{
  "alert_id": 101,
  "created_at_utc": "2026-01-01T10:00:05Z",
  "rule_id": "R03_MASS_USB_COPY",
  "title": "Phát hiện nhiều tệp được ghi ra USB",
  "risk_score": 78,
  "rule_score": 72,
  "anomaly_score": 64,
  "severity": "high",
  "confidence": "medium",
  "evidence": [],
  "process": {},
  "data_findings": {},
  "ai_analysis_id": null,
  "suggested_action": "ask_user",
  "status": "open"
}
```

Không bắt buộc dùng đúng cấu trúc JSON này trong DB; đây là hợp đồng logic để UI, Agent và AI hiểu thống nhất.

## 19. Database schema cần rà soát

Các bảng đang có:

- `events`
- `alerts`
- `actions`
- `status`

Các bảng có thể bổ sung:

- `scan_jobs`
- `scan_findings`
- `protected_directories`
- `ai_analyses`
- `model_registry`
- `user_feedback`
- `audit_logs`
- `schema_version`

Không tạo bảng mới nếu không có use case cụ thể. Ưu tiên migration có thể nâng cấp DB cũ, rollback và backup trước migration.

---

# PHẦN VI – KẾ HOẠCH MACHINE LEARNING VÀ ĐÁNH GIÁ

## 20. Vai trò từng thành phần

| Thành phần | Vai trò | Không làm |
|---|---|---|
| Rule-based | Phát hiện hành vi đã định nghĩa, giải thích rõ | Không phát hiện mọi biến thể chưa có rule |
| Isolation Forest | Xếp hạng độ bất thường so với baseline | Không tự chứng minh đó là mã độc |
| Hybrid Engine | Kết hợp tín hiệu và đưa ra risk score | Không cộng các score chưa hiệu chỉnh |
| Local LLM | Giải thích, tóm tắt, tra cứu tool | Không thay detector, không tự thực thi action |

## 21. Feature engineering cho UEBA

Bắt đầu từ feature hiện có, sau đó chỉ bổ sung khi có event data đáng tin:

| Feature | Định nghĩa | Lưu ý |
|---|---|---|
| `file_rate_60s` | Số thao tác tệp trong 60 giây | Chống duplicate |
| `sensitive_file_rate_60s` | Số sự kiện tác động tới file có PII | Dùng counts, không raw values |
| `unique_extensions_60s` | Số phần mở rộng khác nhau | Cần normalize extension |
| `avg_entropy_60s` | Entropy trung bình mẫu byte | Không coi entropy cao là ransomware chắc chắn |
| `usb_write_rate_60s` | Số file write được quan sát trên mount USB | Phụ thuộc sensor chính xác |
| `mass_rename_rate_30s` | Tốc độ đổi tên hàng loạt | Dùng sequence event |
| `mass_delete_rate_30s` | Tốc độ xóa file | Xem xét cleanup hợp lệ |
| `off_hours` | Ngoài khung giờ cấu hình | Context yếu, không tự tạo HIGH |
| `process_age` | Thời gian từ khi process start | Chỉ khi thu thập được |
| `process_path_context` | Vị trí executable theo nhóm | Không dựa riêng vào Temp/AppData |

Feature phải được chuẩn hóa, version hóa và tính theo cùng một định nghĩa trong train và inference.

## 22. Ba cấu hình thực nghiệm bắt buộc

1. **Rule-only:** chỉ bật rule engine.
2. **ML-only:** chỉ bật Isolation Forest threshold để so sánh khả năng phát hiện bất thường.
3. **Hybrid:** kết hợp rule và Isolation Forest theo policy đã hiệu chỉnh.

LLM không phải cấu hình phát hiện thứ tư. Nếu đánh giá tác động của LLM, tạo thí nghiệm riêng:

- Hybrid không LLM.
- Hybrid + LLM explanation.
- Hybrid + LLM explanation và recommendation.

Không sử dụng kết quả do tác giả tự gán nhãn trên cùng kịch bản đã viết luật làm bằng chứng độ chính xác thực tế. Các bộ dữ liệu hiện có trong `data/eval/` được giữ làm regression test, không dùng như kết quả độc lập duy nhất.

## 23. Bộ chỉ số đánh giá

### 23.1. PII detection

- True Positive (TP), False Positive (FP), False Negative (FN).
- Precision = TP / (TP + FP).
- Recall = TP / (TP + FN).
- F1 = 2 × Precision × Recall / (Precision + Recall).
- Báo cáo riêng theo từng loại PII.

### 23.2. Risk detection

- Confusion matrix theo scenario.
- Precision, Recall, F1 và False Positive Rate.
- Số cảnh báo sai trên giờ/ngày trong phiên sử dụng bình thường.
- Detection latency: median và p95.
- Tỷ lệ sensor permission denied và event dropped.

### 23.3. Performance

- CPU và RAM lúc idle.
- CPU/RAM khi scan file batch.
- CPU/RAM khi event burst.
- Local LLM latency median/p95.
- UI responsiveness và thời gian tải bảng.
- Disk usage của database/log.

### 23.4. Offline / local-only

- Khởi động Agent khi Internet đã ngắt.
- Quét tài liệu giả.
- Phát hiện event và ghi database.
- Gọi model local.
- Hiển thị kết quả trên PySide6.
- Tạo báo cáo local.
- Thu thập bằng chứng kết nối outbound trong điều kiện test.

---

# PHẦN VII – QUY TẮC BẢO MẬT VÀ QUYỀN RIÊNG TƯ

## 24. Nguyên tắc dữ liệu

- Chỉ giám sát thư mục người dùng chọn và có thể bỏ chọn.
- Không quét toàn bộ máy theo mặc định.
- Không lưu raw PII khi không cần thiết.
- Mask sample trước khi ghi DB, log, UI và prompt.
- Không gửi nội dung file lên cloud.
- Không gửi raw document vào Local LLM nếu chỉ cần metadata.
- Cho phép xóa event history, scan findings và chat history theo retention policy.
- Giải thích rõ quyền giám sát và trạng thái từng sensor.
- Không dùng source project để thu thập bí mật của người khác.

## 25. Guardrails cho hành động

- `notify`: có thể thực hiện tự động.
- `ask_user`: tạo cảnh báo và chờ người dùng.
- `quarantine`: luôn cần xác nhận rõ tệp, đường dẫn và hậu quả.
- `block_process`: luôn cần xác nhận PID, process path, publisher nếu có; không áp dụng tự động.
- `restore`: kiểm tra metadata/hash, không ghi đè file hiện có.
- Bảo vệ process hệ thống và chính Agent.
- Ghi audit log cho mọi thao tác approve/reject/execute/restore.
- Hành động lỗi phải giữ trạng thái rõ, không báo thành công giả.

## 26. Local-only policy

- Ollama endpoint phải loopback, ví dụ `http://127.0.0.1:11434`.
- Không dùng model cloud hoặc endpoint ngoài máy trong chế độ local-only.
- Không mở API Ollama ra `0.0.0.0`.
- Dashboard/IPC không bind ra LAN trừ khi có thiết kế xác thực và nhu cầu đã duyệt; mặc định chỉ local.
- Tắt cloud features của Ollama bằng cơ chế cấu hình được phiên bản Ollama đang cài hỗ trợ; kiểm thử sau khi restart.
- Runtime không cần Internet cho chức năng cốt lõi sau khi model/dependencies đã được cài.
- Nếu bật cập nhật, cập nhật phải là hành động riêng, minh bạch và có sự đồng ý.
- “Local inference” không đồng nghĩa “air-gapped”; chỉ tuyên bố offline-capable khi đã có kiểm thử ngắt mạng.

---

# PHẦN VIII – KIỂM THỬ VÀ NGHIỆM THU

## 27. Các nhóm test case tối thiểu

### 27.1. PII Scanner

- [ ] Email hợp lệ và email sai định dạng.
- [ ] Số điện thoại Việt Nam với 0/+84 và các dấu phân cách.
- [ ] CCCD giả hợp lệ theo rule và chuỗi 12 số không hợp lệ.
- [ ] CMND/MST/STK có và không có từ khóa ngữ cảnh.
- [ ] Thẻ thanh toán giả kiểm tra Luhn pass/fail.
- [ ] Secret/API key/DB URI dùng chuỗi giả.
- [ ] Tài liệu chứa nhiều loại PII.
- [ ] Tài liệu không PII có nhiều số để đo false positive.
- [ ] DOCX/XLSX/CSV/PDF text/ZIP/TXT.
- [ ] File encrypted, corrupt, quá lớn, không hỗ trợ.
- [ ] PDF scan và ảnh OCR: trạng thái không hỗ trợ/đã OCR rõ ràng.
- [ ] Không lưu raw PII vào DB/log.

### 27.2. File Monitoring

- [ ] Tạo file.
- [ ] Sửa file.
- [ ] Đổi tên file.
- [ ] Di chuyển file.
- [ ] Xóa file.
- [ ] File ghi kéo dài và file tạm.
- [ ] File dung lượng lớn.
- [ ] Folder bị xóa hoặc mất quyền.
- [ ] Agent tự tạo log/DB/quarantine không gây vòng lặp.
- [ ] Event burst và queue full.

### 27.3. Process/Network/USB

- [ ] Process bình thường truy cập file.
- [ ] Process thử nghiệm mở nhiều file.
- [ ] Process thoát trong khi đang poll.
- [ ] Access denied.
- [ ] PID reuse.
- [ ] Process vừa mở file vừa có connection.
- [ ] Connection lặp lại không tạo hàng loạt duplicate event.
- [ ] USB attach/detach.
- [ ] Copy file giả vào USB.
- [ ] USB đổi drive letter.
- [ ] USB không được nhận diện: sensor status phải báo rõ.

### 27.4. Risk Engine và UEBA

- [ ] Mỗi rule có test positive.
- [ ] Mỗi rule có test benign/negative.
- [ ] Sliding window expiry.
- [ ] Cooldown.
- [ ] Rule interaction và duplicate suppression.
- [ ] Score clamp 0–100.
- [ ] Threshold severity.
- [ ] Model load/save/version mismatch.
- [ ] Cold-start fallback.
- [ ] Baseline không học dữ liệu đã gắn nhãn anomaly.
- [ ] So sánh Rule-only, ML-only, Hybrid.

### 27.5. Local LLM / AI Agent

- [ ] Ollama đang chạy, model có sẵn.
- [ ] Ollama không chạy.
- [ ] Model không có.
- [ ] Timeout.
- [ ] Output sai JSON.
- [ ] Action ngoài allowlist.
- [ ] Risk adjustment quá giới hạn.
- [ ] Prompt injection qua filename/process/event.
- [ ] Tool gọi đúng schema.
- [ ] Tool query giới hạn kết quả và time range.
- [ ] Tool không có quyền chạy shell hoặc sửa file.
- [ ] AI không bịa process state khi dữ liệu không có.
- [ ] User cancel khi AI đang suy luận.

### 27.6. Desktop UI

- [ ] Khởi động app khi Agent chưa chạy.
- [ ] Start/stop/restart Agent.
- [ ] Close window xuống tray.
- [ ] Quit app dừng tiến trình Desktop đúng cách.
- [ ] Agent crash và GUI nhận biết.
- [ ] Ollama unavailable không làm treo UI.
- [ ] Scan lớn không làm treo UI.
- [ ] Dashboard refresh không làm tăng CPU bất thường.
- [ ] Dialog xác nhận action hiển thị target chính xác.
- [ ] Display scaling và độ phân giải khác nhau.
- [ ] Dữ liệu dài, Unicode tiếng Việt, đường dẫn có dấu cách.

### 27.7. Cài đặt và offline

- [ ] Cài mới trên Windows sạch.
- [ ] Chạy bằng user thường.
- [ ] Không có Internet nhưng model đã tải.
- [ ] Gỡ cài đặt.
- [ ] Giữ/xóa data theo lựa chọn.
- [ ] Khôi phục database backup.
- [ ] Cập nhật config không làm mất dữ liệu.

## 28. Tiêu chí nghiệm thu đề xuất

Các con số dưới đây là **mục tiêu kiểm thử**, không phải kết quả đã đạt:

| Hạng mục | Mục tiêu |
|---|---|
| PII Detection | F1 ≥ 0.90 trên tập test độc lập; báo cáo từng loại |
| Risk scenarios | Recall ≥ 0.90 trên bộ kịch bản đã định nghĩa; kèm false positive |
| False positives | Đo trên tình huống benign; hướng tới dưới 10% trên test scenario đã chọn |
| Local AI | Phân tích được khi ngắt Internet sau khi cài đặt/tải model |
| Data privacy | Không có raw PII trong DB/log/prompt theo test kiểm chứng |
| GUI responsiveness | Không treo khi scan và gọi LLM; thao tác có progress/cancel |
| Agent lifecycle | Start/stop/restart/crash recovery có test |
| Human approval | Quarantine/block process không chạy khi chưa approve |
| Installation | Cài chạy được trên máy Windows sạch |
| Evidence | Có test report, log, ảnh và commit tương ứng |

Không cam kết phát hiện 100% mã độc/rò rỉ dữ liệu. Phải công bố phạm vi giám sát và những điểm mù.

---

# PHẦN IX – HƯỚNG DẪN LÀM VIỆC VỚI GIT VÀ MÔI TRƯỜNG

## 29. Nhánh và commit

Tạo nhánh mới từ baseline:

```powershell
cd D:\DoAnTotNghiep\Local-AI-Security-Agent

git status
git add .
git commit -m "chore: save baseline before PySide6 migration"
git switch -c feature/pyside6-desktop
```

Đề xuất quy tắc commit:

- `chore:` cấu hình, dependencies, tooling.
- `refactor:` tái cấu trúc không thay đổi chức năng.
- `feat:` thêm chức năng.
- `fix:` sửa lỗi.
- `test:` thêm/sửa kiểm thử.
- `docs:` tài liệu.

Không commit file DB thật, log chứa thông tin người dùng, file quarantine, model lớn hoặc secret. Kiểm tra `.gitignore` trước mỗi commit.

## 30. Môi trường phát triển

- Dùng một phiên bản Python ổn định thống nhất toàn dự án (ưu tiên Python 3.11.x nếu dependencies hiện tại đã kiểm chứng tương thích; chỉ nâng version khi chạy đủ test).
- Dùng virtual environment `.venv`.
- Lưu dependency runtime và dependency dev tách biệt nếu phù hợp.
- Ghi lại `python --version`, `pip freeze` và `ollama list` trong báo cáo môi trường.
- Không cài thư viện toàn hệ thống khi có thể cài trong venv.
- Chạy test từ thư mục gốc repository.

Lệnh kiểm tra thường dùng:

```powershell
python --version
python -m pip --version
python -m unittest discover -s tests -t .
python run_agent.py --check
python -m eval.run_scenarios
python -m eval.evaluate_detector
ollama list
ollama ps
```

## 31. Dependency cần rà soát

Runtime hiện tại gồm các thư viện như `watchdog`, `psutil`, `python-docx`, `openpyxl`, `streamlit`, `plyer`, `pypdf`, `scikit-learn`. Khi chuyển sang PySide6:

- [ ] Thêm PySide6.
- [ ] Bỏ Streamlit khỏi dependencies của bản desktop chính sau khi không còn sử dụng.
- [ ] Giữ `pandas` nếu eval/report thực sự dùng.
- [ ] Giữ `plyer` chỉ nếu còn cần; ưu tiên Qt/Windows notification path thống nhất.
- [ ] Thêm thư viện biểu đồ nếu chọn; không thêm nhiều thư viện UI chồng chéo.
- [ ] Kiểm tra `joblib` đi kèm scikit-learn và model persistence.
- [ ] Ghim version sau khi tạo môi trường đã test.
- [ ] Tạo `requirements-dev.txt` cho test/lint/format.

---

# PHẦN X – CẤU TRÚC BÁO CÁO TỐT NGHIỆP

## 32. Chương 1 – Tổng quan đề tài

- Bối cảnh bảo vệ dữ liệu cá nhân trên endpoint.
- Vấn đề nghiên cứu và động cơ chọn đề tài.
- Mục tiêu tổng quát/cụ thể.
- Đối tượng và phạm vi nghiên cứu.
- Phương pháp nghiên cứu.
- Đóng góp và giới hạn của đề tài.

## 33. Chương 2 – Cơ sở lý thuyết

- Dữ liệu cá nhân và nguyên tắc bảo vệ dữ liệu.
- Endpoint DLP và mô hình đe dọa.
- Giám sát hoạt động file/process/USB/network trên Windows.
- PII detection: regex, checksum, context matching, NER (nếu triển khai).
- Anomaly detection và UEBA.
- Isolation Forest.
- Rule-based detection và hybrid scoring.
- LLM, Local LLM, Ollama.
- AI Agent, tool calling và Human-in-the-loop.
- PySide6/Qt event loop, worker thread và IPC.

## 34. Chương 3 – Phân tích và thiết kế hệ thống

- Yêu cầu chức năng/phi chức năng.
- Use Case Diagram.
- Kiến trúc tiến trình.
- Data flow và event lifecycle.
- Sequence diagram cho scan, alert, AI tool call, approve/quarantine.
- Thiết kế schema event/alert/action.
- Thiết kế database.
- Thiết kế ML feature pipeline.
- Thiết kế guardrails và threat model.
- Thiết kế giao diện PySide6.

## 35. Chương 4 – Xây dựng và triển khai

- Môi trường phát triển.
- Cấu trúc source.
- PII detection và file extraction.
- Sensors.
- Risk Engine.
- UEBA Isolation Forest.
- Hybrid scoring.
- Ollama và Local AI Agent.
- Tool registry.
- PySide6 Desktop.
- SQLite, approval và quarantine.
- Đóng gói Windows.

## 36. Chương 5 – Kiểm thử và đánh giá

- Môi trường test và cấu hình máy.
- Dataset và cách gán nhãn.
- Test PII detection.
- So sánh Rule-only / ML-only / Hybrid.
- False positive analysis.
- LLM latency và chất lượng explanation/tool usage.
- CPU/RAM và GUI responsiveness.
- Offline/local-only validation.
- Phân tích hạn chế và validity threats.

## 37. Chương 6 – Kết luận và hướng phát triển

- Kết quả đã hoàn thành theo từng mục tiêu.
- Đóng góp kỹ thuật.
- Hạn chế đã biết.
- Hướng phát triển: Sysmon/ETW, baseline cá nhân có kiểm soát, OCR PDF scan, NER tiếng Việt, code signing, service architecture, multi-endpoint management.

**Nguyên tắc viết báo cáo:** chỉ đưa số liệu đã chạy và lưu bằng chứng; không dùng số liệu benchmark giả định; không ghi “real-time” nếu thực tế polling theo chu kỳ; không gọi một kết nối mạng là exfiltration đã được chứng minh.

---

# PHẦN XI – QUẢN LÝ RỦI RO DỰ ÁN

## 38. Rủi ro và phương án xử lý

| Rủi ro | Tác động | Biện pháp |
|---|---|---|
| Chuyển UI tốn thời gian | Trễ tính năng | Giữ backend, chuyển từng trang theo thứ tự |
| Agent crash/treo | Mất giám sát | Lifecycle, heartbeat, restart, logs |
| Windows sensor không đủ quyền | Bỏ sót event | Sensor health, kiểm thử quyền thường/Admin, ghi giới hạn |
| USB detection thiếu ổn định | Sai cảnh báo | Kiểm thử thiết bị thật và bổ sung Windows-specific detector |
| ML baseline không đại diện | False positive/negative | Dữ liệu đa dạng, profile có kiểm soát, đánh giá độc lập |
| LLM phản hồi chậm | UI treo | Worker thread, timeout, cancel, fallback |
| Prompt injection | AI làm sai hướng | Tool allowlist, input untrusted, validate output |
| PII lọt vào log/DB | Vi phạm riêng tư | Central masking, tests, log review |
| Quarantine nhầm file | Mất dữ liệu | Approval, restore, hash, không auto action |
| Scope quá rộng | Không kịp hoàn thành | Ưu tiên MVP, cấm feature creep |
| Installer lỗi | Không demo được | Build sớm, test trên máy sạch từ tuần 13–15 |
| Báo cáo thiếu thực nghiệm | Điểm nghiên cứu yếu | Lập protocol test từ sớm, lưu bằng chứng liên tục |

## 39. Thứ tự ưu tiên nếu tiến độ chậm

Nếu trễ, cắt theo thứ tự sau:

1. Không làm Light Mode.
2. Không làm tự cập nhật ứng dụng.
3. Không làm OCR PDF scan.
4. Không làm Sysmon/ETW nếu sensors cơ bản đã đáp ứng phạm vi.
5. Không thêm Random Forest hoặc thuật toán ML mới.
6. Giảm số tool AI nhưng giữ ít nhất 3 tool đọc dữ liệu hoạt động tốt.
7. Giữ bắt buộc: PySide6, PII detection, file monitoring, rule engine, Isolation Forest, Local LLM explanation, SQLite, approval flow, offline test và báo cáo đánh giá.

---

# PHẦN XII – CHECKLIST BÀN GIAO CUỐI CÙNG

## 40. Source và tài liệu

- [ ] Source code chạy được từ repository sạch.
- [ ] README có hướng dẫn cài đặt và chạy PySide6.
- [ ] Có hướng dẫn tải model Ollama.
- [ ] Có tài liệu kiến trúc cập nhật đúng source.
- [ ] Có danh sách giới hạn và điểm mù.
- [ ] Có dependency versions.
- [ ] Có Git history hợp lý và tag release.

## 41. Sản phẩm

- [ ] PySide6 desktop app.
- [ ] Background Agent.
- [ ] PII Scanner.
- [ ] File/Process/USB/Network monitoring theo phạm vi đã xác nhận.
- [ ] Rule-based detection.
- [ ] Isolation Forest UEBA.
- [ ] Hybrid Risk Engine.
- [ ] Local AI Assistant với tool allowlist.
- [ ] Dashboard và Incident Center.
- [ ] Quarantine/Restore có phê duyệt.
- [ ] SQLite và retention.
- [ ] System Tray và notifications.
- [ ] Installer Windows.

## 42. Bằng chứng

- [ ] Unit test report.
- [ ] Integration/E2E test report.
- [ ] PII evaluation report.
- [ ] Rule/ML/Hybrid comparison report.
- [ ] False-positive analysis.
- [ ] Performance benchmark.
- [ ] Offline/local-only test evidence.
- [ ] Ảnh giao diện thực tế.
- [ ] Video demo.
- [ ] Bản cài đặt kiểm thử trên Windows sạch.

## 43. Kịch bản demo bảo vệ hội đồng

Thời lượng đề xuất: 7–10 phút.

1. Mở ứng dụng PySide6, trình bày trạng thái bảo vệ và Local AI.
2. Chọn thư mục sandbox có dữ liệu cá nhân giả.
3. Chạy quét và hiển thị PII findings đã che.
4. Tạo một chuỗi thao tác file an toàn trong sandbox để kích hoạt rule/anomaly.
5. Hiển thị cảnh báo, evidence, rule score và anomaly score.
6. Hỏi AI Assistant về cảnh báo; quan sát tool call và giải thích dựa trên event thật.
7. Mở Incident Center, xác nhận hành động thử nghiệm; thực hiện quarantine trên tệp giả và khôi phục.
8. Ngắt Internet và chứng minh Ollama local vẫn phân tích được (đã chuẩn bị model trước).
9. Trình bày kết quả đánh giá Rule-only / ML-only / Hybrid và những giới hạn đã biết.

Không chạy ransomware/malware thật trong buổi bảo vệ. Dùng các kịch bản mô phỏng lành tính, dữ liệu giả và thư mục sandbox.

---

# PHẦN XIII – CÔNG VIỆC BẮT ĐẦU NGAY

## 44. Danh sách việc đầu tiên cần làm

Thực hiện theo đúng thứ tự:

1. [ ] Xác nhận đường dẫn repository gốc trên máy Windows.
2. [ ] Sao lưu repository hiện tại.
3. [ ] Tạo commit baseline và nhánh `feature/pyside6-desktop`.
4. [ ] Chạy bộ test hiện tại và lưu kết quả.
5. [ ] Chạy Agent + dashboard hiện tại với sandbox.
6. [ ] Sửa lifecycle Agent và các lỗi backend mức nghiêm trọng.
7. [ ] Bổ sung cấu hình UEBA model path và kiểm tra model load.
8. [ ] Đồng bộ README/rule documentation.
9. [ ] Tạo cấu trúc `app/` cho PySide6.
10. [ ] Tạo MainWindow, Sidebar, Dashboard skeleton.
11. [ ] Kết nối PySide6 với SQLite và hiển thị heartbeat thật.
12. [ ] Mới chuyển các trang còn lại.

## 45. Lệnh Windows mẫu

Điều chỉnh đường dẫn theo repository thực tế:

```powershell
cd D:\DoAnTotNghiep\Local-AI-Security-Agent

# Kiểm tra trạng thái Git
git status

# Tạo commit baseline nếu chưa có
git add .
git commit -m "chore: save baseline before PySide6 migration"

# Tạo nhánh phát triển
git switch -c feature/pyside6-desktop

# Kiểm tra Python và môi trường
python --version
python -m pip --version

# Chạy test hiện có
python -m unittest discover -s tests -t .

# Kiểm tra Agent và Ollama
python run_agent.py --check

# Chạy đánh giá kịch bản hiện có
python -m eval.run_scenarios
python -m eval.evaluate_detector
```

Nếu test baseline đang fail, ghi lại lỗi và phân loại trước khi sửa; không che lỗi bằng cách bỏ test.

---

# QUYẾT ĐỊNH CUỐI CÙNG

Trong 4 tháng, phát triển sản phẩm theo định hướng:

**PySide6 Desktop Application + Python Background Security Agent + Rule-based Detection + Isolation Forest UEBA + Ollama/Qwen Local AI + SQLite.**

Không viết lại backend từ đầu. Không duy trì Streamlit làm giao diện sản phẩm chính. Không thêm nhiều mô hình AI không cần thiết. Tập trung làm cho các cảm biến hoạt động đúng trên Windows, phát hiện có bằng chứng, ML được đánh giá độc lập, AI có công cụ nhưng bị giới hạn, dữ liệu được bảo vệ và ứng dụng có thể cài đặt, vận hành thực tế.

**Tiêu chí thành công không phải số lượng tính năng, mà là một phần mềm có thể cài đặt, hoạt động ổn định, có kiểm thử tái lập, có giới hạn được công bố rõ ràng và có bằng chứng rằng các chức năng cốt lõi thực sự chạy cục bộ.**
