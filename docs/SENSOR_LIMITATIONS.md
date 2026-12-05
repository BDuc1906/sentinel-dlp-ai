# PHẠM VI GIÁM SÁT & GIỚI HẠN CẢM BIẾN (SENSOR SCOPE & LIMITATIONS)

> Tài liệu công bố minh bạch năng lực thực tế và giới hạn kỹ thuật của các cảm biến trong **Sentinel DLP AI** trên Windows. Ứng dụng **không** quảng cáo khả năng giám sát toàn bộ hệ điều hành ở mức nhân (Kernel-level).

---

## 1. Phạm vi cảm biến hỗ trợ thực tế

| Cảm biến | Cơ chế kỹ thuật | Dữ liệu thu được | Phạm vi hiệu lực |
| :--- | :--- | :--- | :--- |
| **File Watcher** | `watchdog` (`ReadDirectoryChangesW` trên Windows) | `file_created`, `file_modified`, `file_moved`, `file_deleted`, `usb_write` | Chỉ theo dõi các thư mục trong `watch_dirs` và các ổ USB di động được gắn; bỏ qua `exclude_dirs`, tệp tạm (`~$`, `.crdownload`, `.part`, `.swp`) và tệp nội bộ của Agent. |
| **USB Monitor** | `psutil.disk_partitions` + Win32 `GetDriveTypeW` (`DRIVE_REMOVABLE = 2`) | `usb_inserted`, danh sách ổ di động gắn/rút | Phát hiện theo chu kỳ `usb_poll_sec` (mặc định 3s); tự động gắn/gỡ `FileWatcher` tag `"usb"` lên điểm gắn mới. |
| **Process Monitor** | `psutil.process_iter` + `open_files()` + `net_connections(kind="inet")` | `process_access`, `process_net`, `app_telemetry`, `trusted_telemetry` | Chỉ kiểm tra các tệp mở nằm trong `watch_dirs` có phần mở rộng thuộc `SCAN_EXT` và các kết nối TCP `ESTABLISHED` tới IP ngoài mạng nội bộ. |

---

## 2. Các giới hạn kỹ thuật đã xác nhận

1. **Giới hạn của polling `psutil.open_files()`:**
   - Process Monitor quét theo chu kỳ (`process_poll_sec`, mặc định 10s). Các tiến trình tồn tại rất ngắn (mở tệp, đọc xong và thoát giữa hai lần quét) **có thể bị bỏ sót**.
   - Các tiến trình hệ thống hoặc chạy với đặc quyền cao (SYSTEM / Administrator) sẽ trả `psutil.AccessDenied` nếu Agent chạy ở quyền người dùng chuẩn. Số lượng tiến trình bị từ chối quyền được đếm vào `access_denied_count` và hiển thị trong phần chẩn đoán.
2. **Tiến trình tin cậy (`trusted_processes`) và ứng dụng được giám sát (`monitored_apps`):**
   - `trusted_processes` (ví dụ `explorer.exe`, `msmpeng.exe`, `searchindexer.exe`) không bị gán cảnh báo chặn tiến trình `R05`/`R09` để tránh làm treo hệ điều hành, nhưng **không bị bỏ qua hoàn toàn telemetry** nếu phát sinh kết nối mạng ngoài hoặc thuộc nhóm ứng dụng cần theo dõi.
   - Các ứng dụng trong `monitored_apps` (`chrome.exe`, `msedge.exe`, `firefox.exe`, `onedrive.exe`, `dropbox.exe`, `googledrivefs.exe`) được ghi nhận `app_telemetry` khi mở tệp trong vùng bảo vệ, nhưng ứng dụng **không giải mã lưu lượng TLS/HTTPS của trình duyệt** để đọc nội dung tải lên web.
3. **Chưa hỗ trợ ở tầng nhân (Kernel / Driver):**
   - Không cài đặt Windows File System MiniFilter Driver (chưa chặn đồng bộ lệnh ghi đĩa/ghi USB ở tầng kernel trước khi ghi xảy ra; can thiệp cách ly/dừng tiến trình hoạt động theo cơ chế phát hiện + Human-in-the-Loop).
   - Chưa giám sát clipboard, ảnh chụp màn hình hoặc các tiến trình đọc tệp bằng memory-mapped I/O mà không giữ file handle lúc quét.
4. **Phát hiện mất sự kiện và mất kết nối Agent:**
   - Hàng đợi sự kiện có giới hạn (`maxsize = 20000`); nếu sự kiện đến quá nhanh vượt ngưỡng, bộ đếm `dropped_events` tăng lên và được báo trên Dashboard / System Monitor.
   - Nếu Agent dừng đột ngột/mất kết nối (heartbeat quá 15s khi trạng thái DB vẫn là `running`), giao diện chuyển trạng thái sang **`MẤT KẾT NỐI`** thay vì báo hoạt động giả.
