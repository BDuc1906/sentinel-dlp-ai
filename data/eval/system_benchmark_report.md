# BÁO CÁO ĐO ĐẠC HIỆU NĂNG TOÀN HỆ THỐNG (SENTINEL DLP AI)

- **Thời gian thực nghiệm:** 2026-12-05 00:19:31
- **Nền tảng:** win32 (Python 3.14.7)
- **Model cấu hình:** `qwen3.5:4b`

## 1. Tài nguyên Hệ thống & Thời gian Khởi động

| Thành phần đo | Giá trị đo thực tế | Ghi chú kỹ thuật |
|---|---|---|
| Khởi động lạnh Agent stack | 2645.6 ms (subproc 2922.3 ms) | Nạp config, RiskEngine, UEBA |
| Khởi động lạnh Desktop UI (PySide6) | 455.7 ms (subproc 543.7 ms) | Nạp Qt6 + MainWindow (lazy pages) |
| Agent CPU nhàn rỗi | 0.0% | Tiến trình nền không tải nặng |
| Agent + ML RSS (trước UI) | 177.0 MB | Bao gồm scikit-learn, Watchdog, SQLite |
| Tổ hợp Full App + ML + PySide6 RSS | 200.5 MB | Bao gồm Qt6 GUI + ML trong 1 tiến trình |
| Thời gian block UI vòng lặp (cached) | 3.38 ms | Đảm bảo không treo giao diện người dùng |

## 2. Tốc độ Quét Tệp, Cache & Đường ống Sự kiện (Detection Pipeline)

| Chỉ số | Kết quả |
|---|---|
| Quét tệp lần đầu (uncached) | 26.67 ms |
| Quét lại tệp không đổi `(mtime_ns, size)` (cache hit) | 0.31 ms (nhanh gấp **86.0x**) |
| Độ trễ Event -> DB -> Hybrid Alert (Median / P95) | 17.9 ms / 27.45 ms |
| SQLite `PRAGMA integrity_check` | `OK` (0.16 ms) |

## 3. Hiệu năng Suy luận Cục bộ (Ollama / Qwen)

- **Trạng thái phần cứng thực thi (`/api/ps`):** `52% GPU / 48% CPU` | VRAM: `1820.6 MB`, System RAM (model spill): `1680.4 MB` | Tiến trình Ollama RSS: `88.8 MB`
- **Streaming TTFT (Time-To-First-Token):** `17293.8 ms` (lỗi: `không`)
- **Thời gian nạp model (`load_duration`):** `13254.5 ms` | **Sinh token (`eval_duration`):** `8388.7 ms` (11.7 tok/s)
- **Tổng thời gian trả lời Streaming:** `25.68 giây`
- **Phân tích JSON cảnh báo nền (Tầng AI):** `20.63 giây` (Thành công: `True`)
- **Đánh giá trung thực:** Độ trễ cao (phụ thuộc CPU/GPU offload và nạp mô hình); thực thi bất đồng bộ để không chặn UI/Detection.