# CHƯƠNG 2: CƠ SỞ LÝ THUYẾT VÀ CÁC CÔNG NGHỆ NỀN TẢNG

## 2.1. Khái quát về hệ thống phòng chống thất thoát dữ liệu (DLP)

Hệ thống phòng chống thất thoát dữ liệu (Data Loss Prevention - DLP) là tập hợp các công nghệ và quy trình nhằm đảm bảo dữ liệu nhạy cảm không bị truy cập, sử dụng sai mục đích hoặc thất thoát ra bên ngoài phạm vi an toàn. Trong an ninh thông tin, dữ liệu được phân loại theo ba trạng thái hoạt động:
1. **Data in Transit (Dữ liệu đang truyền tải):** Dữ liệu di chuyển qua các kênh mạng nội bộ hoặc Internet (email, kết nối socket, giao thức HTTP/HTTPS, FTP).
2. **Data in Use (Dữ liệu đang sử dụng):** Dữ liệu được nạp vào bộ nhớ RAM, đang được các tiến trình đọc, ghi hoặc thao tác bởi người dùng tại máy trạm.
3. **Data at Rest (Dữ liệu tĩnh / Đang lưu trữ):** Dữ liệu nằm tĩnh trên các phân vùng đĩa cứng, ổ cứng di động, hoặc thư mục lưu trữ cục bộ.

Hệ thống được phát triển trong đề tài này là một giải pháp **Endpoint DLP** (DLP trên thiết bị đầu cuối), tập trung trực tiếp vào trạng thái **Data in Use** và **Data at Rest**, kết hợp giám sát kênh rò rỉ ngoại vi (USB) và socket mạng ra ngoài.

---

## 2.2. Nhận diện dữ liệu nhạy cảm (PII & Secret Detection)

### 2.2.1. Biểu thức chính quy và thuật toán kiểm tra tính hợp lệ (Checksum Validation)
Việc nhận diện dữ liệu nhạy cảm chỉ bằng Regex thô thường tạo ra tỷ lệ báo động giả (False Positive) rất lớn (ví dụ: chuỗi 12 chữ số ngẫu nhiên có thể bị nhận nhầm thành CCCD). Do đó, hệ thống áp dụng kỹ thuật kết hợp **Regex + Validation Logic**:

1. **Căn cước công dân (CCCD 12 số):**
   - Biểu thức: `(?<!\d)\d{12}(?!\d)`.
   - Kiểm tra mã tỉnh: 3 chữ số đầu phải thuộc tập 63 mã tỉnh/thành phố hợp lệ của Việt Nam theo danh mục của Bộ Công an (ví dụ: `001` - Hà Nội, `079` - TP. Hồ Chí Minh).
   - Kiểm tra mã thế kỷ & giới tính (chữ số thứ 4): `0-9` tương ứng với các thế kỷ 20, 21, 22.
   - Kiểm tra năm sinh (chữ số thứ 5 và 6): Hai chữ số năm sinh phải $\le$ năm hiện tại.
2. **Số thẻ thanh toán quốc tế (Visa, MasterCard, JCB, Amex):**
   - Biểu thức: `(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)`.
   - Kiểm tra tiền tố IIN/BIN (4 chữ số cho Visa, 51-55 cho MasterCard, 35 cho JCB, 34/37 cho Amex).
   - **Thuật toán Luhn (Mod 10):** Xác thực tổng kiểm tra tính toàn vẹn của dãy số thẻ:
     $$\sum_{i=1}^{n} f(d_i) \equiv 0 \pmod{10}$$
     Trong đó, các chữ số ở vị trí chẵn từ phải sang trái được nhân đôi; nếu kết quả $\ge 10$ thì trừ đi 9.
3. **Khóa API (API Keys) và Chuỗi kết nối cơ sở dữ liệu (Database URI):**
   - Áp dụng các mẫu biểu thức chính quy entropy cao đặc trưng cho từng nhà cung cấp:
     - OpenAI: `sk-proj-[A-Za-z0-9_-]{30,}`, `sk-[a-zA-Z0-9]{32,}`.
     - GitHub: `ghp_[A-Za-z0-9]{36}`, `github_pat_[A-Za-z0-9_]{60,}`.
     - AWS: `AKIA[0-9A-Z]{16}`.
     - Database URI: `(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|redis)://[^\s]+`.

### 2.2.2. Kỹ thuật che giấu dữ liệu (Data Masking)
Theo nguyên tắc thiết kế **Zero Raw PII Storage**, hệ thống tuyệt đối không lưu trữ chuỗi nhạy cảm thô:
- Thẻ ngân hàng: Chỉ giữ lại 4 chữ số cuối, toàn bộ chữ số trước đó được thay bằng `*` (ví dụ: `************1234`).
- CCCD/CMND: Chỉ giữ lại 3 chữ số cuối (ví dụ: `*********456`).
- API Key / Database URI: Thay thế toàn bộ mật khẩu và chuỗi khóa bí mật bằng `***` (ví dụ: `postgres://admin:***@localhost:5432/db`).

---

## 2.3. Độ hỗn loạn thông tin (Shannon Entropy) và nhận diện Ransomware

Claude Shannon (1948) định nghĩa độ hỗn loạn thông tin của một nguồn dữ liệu rời rạc $X = \{x_1, x_2, \dots, x_n\}$ với phân bố xác suất $P(x_i)$ theo công thức:

$$H(X) = - \sum_{i=1}^{n} P(x_i) \log_2 P(x_i)$$

Đối với dữ liệu tệp nhị phân trên máy tính, mỗi byte có giá trị rời rạc từ $0$ đến $255$ ($n = 256$). Do đó, giá trị entropy cực đại lý thuyết là:
$$H_{max} = \log_2(256) = 8.0 \text{ bits/byte}$$

- **Đặc tính vật lý của dữ liệu:**
  - Văn bản thuần túy (Plaintext, code): $H \approx 3.5 - 5.0$.
  - Tài liệu nén thông thường (Word, ZIP, MP3): $H \approx 6.0 - 7.2$.
  - Dữ liệu bị mã hóa bởi các thuật toán mã hóa hiện đại (AES-256, RSA, ChaCha20 của Ransomware) hoặc mã độc: $H \ge 7.6 - 7.98$ (tiến gần đến phân bố đồng đều ngẫu nhiên hoàn hảo).

Bằng cách đo entropy trên khối 64KB đầu tiên của tệp khi có sự kiện `file_created` hoặc `file_modified`, hệ thống có thể phát hiện tức thì hành vi mã hóa phá hoại của Ransomware ngay cả khi mã độc không đổi tên file thành các phần mở rộng quen thuộc.

---

## 2.4. Phân tích hành vi người dùng và thực thể (UEBA) bằng Isolation Forest

### 2.4.1. Nguyên lý giải thuật Isolation Forest
Isolation Forest (Liu et al., 2008) là giải thuật học máy không giám sát chuyên biệt cho bài toán phát hiện dị biệt (Anomaly Detection). Khác với các thuật toán truyền thống cố gắng mô hình hóa vùng dữ liệu bình thường (như SVM hay k-Means), Isolation Forest hoạt động dựa trên hai tính chất cơ bản của dị biệt:
1. Các điểm dị biệt chiếm thiểu số (few).
2. Các điểm dị biệt có giá trị thuộc tính khác biệt xa so với các điểm bình thường (different).

Thuật toán liên tục chia cắt không gian mẫu bằng cách chọn ngẫu nhiên một thuộc tính và một giá trị cắt ngẫu nhiên giữa giá trị nhỏ nhất và lớn nhất của thuộc tính đó, tạo thành cây cô lập (Isolation Tree - iTree). Điểm dị biệt sẽ bị cô lập ở độ sâu (path length $h(x)$) rất ngắn so với các điểm dữ liệu bình thường.

Điểm bất thường (Anomaly Score) của mẫu $x$ trên rừng gồm $m$ cây được tính bởi:
$$s(x, n) = 2^{-\frac{E(h(x))}{c(n)}}$$
Trong đó:
- $E(h(x))$ là độ sâu trung bình của mẫu $x$ trên tập các cây cô lập.
- $c(n)$ là độ sâu trung bình của cây tìm kiếm nhị phân không thành công với kích thước mẫu $n$:
  $$c(n) = 2 \ln(n - 1) + 0.5772156649 \text{ (Euler-Mascheroni constant)} - \frac{2(n - 1)}{n}$$

### 2.4.2. Thiết kế Vector đặc trưng hành vi (Feature Engineering)
Hệ thống tính toán vector đặc trưng 6 chiều $X \in \mathbb{R}^6$ theo cửa sổ trượt 60 giây gần nhất:
$$X = [f_{\text{hour}}, f_{\text{off\_hours}}, f_{\text{file\_rate}}, f_{\text{sens\_rate}}, f_{\text{avg\_entropy}}, f_{\text{unique\_exts}}]$$

| Đặc trưng | Kiểu | Ý nghĩa an ninh |
|---|---|---|
| $f_{\text{hour}}$ | Float | Giờ thực hiện thao tác trong ngày ($0.0 - 24.0$) |
| $f_{\text{off\_hours}}$ | Nhị phân (0/1) | Thao tác ngoài giờ hành chính (trước 7h, sau 19h hoặc cuối tuần) |
| $f_{\text{file\_rate}}$ | Integer | Tần suất thao tác tệp trong 60 giây gần nhất |
| $f_{\text{sens\_rate}}$ | Integer | Tần suất thao tác tệp chứa dữ liệu nhạy cảm trong 60 giây |
| $f_{\text{avg\_entropy}}$ | Float | Độ hỗn loạn byte trung bình của các tệp trong cửa sổ ($0.0 - 8.0$) |
| $f_{\text{unique\_exts}}$ | Integer | Số lượng định dạng đuôi tệp khác nhau bị tác động đồng thời |

---

## 2.5. Mô hình ngôn ngữ lớn cục bộ (Local LLM) và cơ chế Tool Calling

### 2.5.1. Mô hình Qwen 3.5 4B và Ollama Runtime
Ollama là môi trường thực thi (Inference Runtime) tối ưu hóa cho các mô hình mã nguồn mở trên máy tính cá nhân. Với cấu trúc lượng tử hóa (Quantization GGUF 4-bit / 8-bit), mô hình **Qwen 3.5 4B** của Alibaba Cloud có thể chạy mượt mà trên phần cứng máy tính phổ thông (CPU Core i5/i7, 8GB-16GB RAM) mà không cần card đồ họa rời đắt tiền.

### 2.5.2. Vòng lặp Agent OODA Loop và Gọi công cụ (Tool Calling)
Mô hình hoạt động theo chu trình tự trị **OODA Loop**:
- **Observe (Quan sát):** Nhận yêu cầu từ người dùng và nhật ký sự cố hệ thống.
- **Orient (Định hướng):** Phân tích xem cần những thông tin kỹ thuật bổ sung nào để đưa ra kết luận chính xác.
- **Decide (Quyết định):** Phát sinh lời gọi hàm có cấu trúc JSON (Tool Call) theo schema định nghĩa sẵn (ví dụ: gọi `get_alert_detail(alert_id=1)` hoặc `get_process_info(pid=1420)`).
- **Act (Hành động):** Hệ thống Desktop thực thi lệnh đọc cơ sở dữ liệu SQLite cục bộ, trả kết quả JSON về cho mô hình tổng hợp ra lời giải thích và khuyến nghị an ninh cuối cùng cho người dùng.

---

## 2.6. Đối chiếu với khung ma trận tấn công MITRE ATT&CK

Hệ thống được thiết kế bao phủ các kỹ thuật tấn công trọng yếu trong ma trận **MITRE ATT&CK for Enterprise**:

| Mã MITRE ATT&CK | Tên kỹ thuật | Mô tả tấn công | Quy tắc phát hiện tương ứng |
|---|---|---|---|
| **T1052.001** | Exfiltration Over Physical Medium: USB | Rò rỉ dữ liệu qua thiết bị lưu trữ ngoại vi USB | `R02_SENSITIVE_TO_USB`, `R03_MASS_USB_COPY` |
| **T1560.001** | Archive Collected Data: Archive via Utility | Nén dữ liệu nhạy cảm vào file zip để tẩu tán | `R04_ARCHIVE_SENSITIVE` |
| **T1005** | Data from Local System | Tiến trình lạ thu thập hàng loạt tài liệu người dùng | `R05_MASS_FILE_ACCESS` |
| **T1036.008** | Masquerading: File Extension | Đổi đuôi tệp nhạy cảm thành tệp nhị phân giả mạo | `R06_EXTENSION_DISGUISE` |
| **T1486** | Data Encrypted for Impact | Ransomware mã hóa dữ liệu hàng loạt | `R07_RANSOM_LIKE_RENAME`, `R10_HIGH_ENTROPY_ENCRYPTED` |
| **T1485** | Data Destruction | Xóa hàng loạt dữ liệu để phá hoại hoặc phi tang | `R08_MASS_DELETE` |
| **T1041** | Exfiltration Over C2 Channel | Tiến trình lạ vừa mở tệp vừa gửi socket ra mạng | `R09_NET_WITH_FILES` |
| **Behavioral** | Insider Threat / Anomalous Pattern | Đột biến thao tác dữ liệu ngoài thói quen nền | `R11_UEBA_ANOMALY` |
