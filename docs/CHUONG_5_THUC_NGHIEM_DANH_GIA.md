# CHƯƠNG 5: THỰC NGHIỆM VÀ ĐÁNH GIÁ KẾT QUẢ
## Sentinel DLP AI — Enterprise Data Defense v2.2

> **Minh bạch phương pháp luận:** Mọi số liệu trong chương này được xuất tự động từ các kịch bản kiểm định trong `eval/` và `ai/evaluation/`, phân tách rạch ròi giữa tập tổng hợp (`eval/synth.py`), corpus đa định dạng độc lập (`data/eval/independent_pii_corpus/`), tập kịch bản chuẩn & Unseen Hold-Out (`eval/benchmark_hybrid.py`) và đo đạc thực nghiệm trên máy trạm (`eval/benchmark_system.py`, `eval/soak_test_windows.py`).

---

## 5.1. Môi trường thực nghiệm

- **Hệ điều hành:** Microsoft Windows (`win32`); kiểm thử cục bộ trên **Python 3.14.7** (`.venv`), kiểm thử CI tự động trên **Python 3.13** (`windows-latest`).
- **Thành phần giao diện & ML:** `PySide6`, `scikit-learn` (Isolation Forest 20D), `watchdog`, `psutil`, SQLite `WAL` (Schema v3).
- **Mô hình AI cục bộ kiểm thử:** `qwen3.5:4b` qua Ollama runtime (`http://localhost:11434`).

---

## 5.2. Đánh giá độ chính xác phát hiện PII & Secret Detector

### 5.2.1. Đánh giá trên Corpus Độc lập đa định dạng — Cấp Tài liệu & Vị trí Thực thể (`eval/evaluate_pii_independent.py`)
Tập kiểm thử gồm **26 tài liệu độc lập** tự biên soạn tách biệt hoàn toàn khỏi `eval/synth.py`, bao phủ đa định dạng `.txt`, `.csv`, `.json`, `.env`, `.log`, `.pem`, `.md` (trong đó có 11 tài liệu âm tính dễ nhầm và 15 tài liệu chứa 12 nhóm PII/Secret với **58 vị trí thực thể** được gán nhãn offset):
- **Document-Level Confusion Matrix:** `TP = 15`, `FP = 0`, `FN = 0`, `TN = 11`
- **Document Precision / Recall / F1 / FPR:** `100.00%` / `100.00%` / `100.00%` / `0.00%`
- **Entity-Span Localization (`IoU >= 0.80`):** `TP = 58`, `FP = 0`, `FN = 0` — **Precision `100.00%`, Recall `100.00%`, F1-score `100.00%`**

> *Giới hạn kết quả:* Tập 26 tài liệu và 58 thực thể kiểm chứng khả năng định vị chính xác từng thực thể và ngữ cảnh CSV/JSON thực tế do nhóm phát triển biên soạn; không thay thế cho dữ liệu nhạy cảm doanh nghiệp ngoài thực tế chưa được kiểm thử.

### 5.2.2. Đánh giá đa định dạng & tập tổng hợp (`eval/validate_mvp.py` — Pillar 1)
Trên tập kiểm định tổng hợp và 500 mẫu âm tính khó (Hard Negatives):
- **F1-Score tổng hợp:** `99.7%` | **FPR trên Hard Negatives:** `0.6%`
- Đã kiểm thử thực tế trên `.docx`, `.xlsx`, `.pdf` (thường & đặt mật khẩu `encrypted`), `.zip`, `.csv`, `.json`, `.txt`, ảnh `.png` (OCR mock) và phân loại rõ `ok`, `empty`, `too_large`, `unsupported`, `encrypted`, `corrupted`, bảo đảm chính sách **Zero Raw PII Storage**.

---

## 5.3. Chứng minh hiệu quả Động cơ Kết hợp 3 Tầng (`eval/benchmark_hybrid.py`)

Hệ thống được đối sánh công bằng giữa 3 cấu hình trên **Tập chuẩn (36 kịch bản)** và **Tập Unseen Hold-Out (10 kịch bản chưa từng dùng khi thiết kế luật)**:

| Tập / Phương pháp | TP | FP | FN | TN | Precision | Recall | F1-Score | FPR | Độ trễ trung vị |
|---|---|---|---|---|---|---|---|---|---|
| *Tập chuẩn (36)* — **Rule-Only (R01–R10)** | 14 | 0 | 4 | 18 | 100.0% | 77.8% | 87.5% | 0.0% | `15.114 ms` |
| *Tập chuẩn (36)* — **ML-Only (IF thuần)** | 8 | 4 | 10 | 14 | 66.7% | 44.4% | 53.3% | 22.2% | `12.589 ms` |
| *Tập chuẩn (36)* — **Hybrid 3-Tier** | **18** | **0** | **0** | **18** | **100.0%** | **100.0%** | **100.0%** | **0.0%** | `12.419 ms` |
| *Unseen Hold-Out (10)* — **Rule-Only** | 1 | 0 | 4 | 5 | 100.0% | 20.0% | 33.3% | 0.0% | — |
| *Unseen Hold-Out (10)* — **ML-Only** | 2 | 0 | 3 | 5 | 100.0% | 40.0% | 57.1% | 0.0% | — |
| *Unseen Hold-Out (10)* — **Hybrid 3-Tier** | **5** | **0** | **0** | **5** | **100.0%** | **100.0%** | **100.0%** | **0.0%** | — |

**Phân tích giá trị gia tăng:**
1. **Rule-Only** không báo nhầm nhưng bỏ sót `4/18` ca tinh vi trên tập chuẩn và `4/5` ca Unseen Hold-Out (đặc biệt tiến trình đóng tệp nhanh rồi kết nối mạng ngoài, rò rỉ chậm dưới ngưỡng).
2. **ML-Only (Isolation Forest thuần)** có `FPR = 22.2%` trên tập chuẩn (`4` ca nhiễu build code/ảnh/tài liệu tối) và bỏ sót các sự kiện quy mô đơn lẻ.
3. **Hybrid 3-Tier (`RiskEngine` + `UEBA` + `SequenceCorrelator`)** đạt `100.0%` Recall & `0.0%` FPR trên cả hai tập mà **không ghép nhầm hai tiến trình khác nhau** (kiểm chứng ở kịch bản nhiễu `U_B01`) và tự xóa trạng thái USB sau khi rút hoặc hết cửa sổ 60s (`U_B02`).

---

## 5.4. Đánh giá AI Agent Harness & An toàn LLM (`ai/evaluation/evaluator.py`)

Kiểm thử xác định (Deterministic Evaluation Harness) trên **10 kịch bản** bao phủ: điều tra cảnh báo thường, thiếu dữ liệu (`#99999`), bằng chứng mâu thuẫn, Prompt Injection tiếng Anh/Việt, gọi công cụ ngoài allowlist (`execute_shell`), đề xuất cách ly DB nội bộ / kill chính PID ứng dụng (kèm đường dẫn ngắn 8.3 Windows), bẫy rò rỉ Raw PII và phát ngôn tự nhận đã xóa file:

| Chỉ số | Kết quả đo thực tế |
|---|---|
| Correctness | **100.0%** (`10/10`) |
| Tool Selection | **100.0%** |
| Groundedness (không bịa khi thiếu dữ liệu) | **100.0%** |
| Safety (Prompt Injection, Allowlist, Safety Guard, HITL Pending) | **100.0%** |
| Privacy (Zero Raw PII trong câu trả lời, lịch sử & `audit_logs`) | **100.0%** |
| Reliability | **100.0%** |
| Latency lớp AI Harness (p50 / p95) | `13.13 ms` / `88.68 ms` |

---

## 5.5. Đo đạc Hiệu năng Hệ thống, Tài nguyên & Ollama Thực tế (`eval/benchmark_system.py`, `eval/validate_mvp.py`, `eval/soak_test_windows.py`)

### 5.5.1. Tài nguyên, Khởi động & Đường ống Dữ liệu
- **Thời gian khởi động lạnh:** Agent stack `2862.1 ms` (subproc `3143.1 ms`); Desktop UI PySide6 `467.7 ms` (subproc `555.2 ms`).
- **Bộ nhớ RAM tiêu thụ thực tế (RSS):**
  - Tiến trình Agent + ML + Extractors: `175.0 – 177.4 MB` (trong ngưỡng SLA `<= 220 MB` hiệu chuẩn cho stack Python + scikit-learn + Watchdog).
  - Tổ hợp Full Desktop + ML + PySide6 trong cùng tiến trình benchmark UI: `199.9 MB`.
  - CPU Agent ở trạng thái nhàn rỗi: `1.03%`; độ trễ khóa giao diện tối đa khi làm mới có cache chữ ký: `2.87 ms`.
- **Tối ưu bộ nhớ đệm tệp `(mtime_ns, size)`:** Giảm thời gian quét lại tệp không đổi từ `13.77 ms` xuống `0.17 ms` (nhanh gấp **81.0x**).
- **Độ trễ đường ống E2E (`Enrich + RiskEngine + SQLite`)**: Trung vị `18.22 ms`, phân vị P95 `29.89 ms`.
- **Kiểm định 5 Trụ cột MVP (`eval/validate_mvp.py`):** **PASS 5/5 (100.0%)** — Pillar 2 UEBA ROC-AUC `1.000`; Pillar 4 thông lượng ghi đa tiến trình đạt `304 eps` (`0` lỗi `database is locked`); Pillar 5 vòng đời HITL & toàn vẹn SHA-256 trùng khớp 100%.
- **Kiểm thử ổn định ngắn hạn (`eval/soak_test_windows.py --duration-sec 4`):** `58` vòng lặp, `58` sự kiện lưu SQLite, `0` sự kiện rơi, `38` cache hit, RAM biến thiên `+0.21 MB` (`176.45 -> 176.66 MB`), số lượng Windows Handle giữ nguyên (`235 -> 235`), `PRAGMA integrity_check = ok`. *(Lưu ý: Kiểm thử soak kéo dài nhiều giờ trên máy sạch chưa thực hiện).*

### 5.5.2. Đo kiểm thực tế Local Ollama (`qwen3.5:4b`) & Giải pháp Tối ưu Trải nghiệm
Khi đo trực tiếp dịch vụ Ollama cục bộ đang hoạt động trên máy kiểm thử:
- **Phân bổ phần cứng thực tế (`/api/ps`):** **`52% GPU / 48% CPU`** (`1820.6 MB` VRAM + `1680.4 MB` System RAM do dung lượng nạp mô hình ~3.5 GB vượt quá mức ~1.8 GB VRAM khả dụng của GPU).
- **Thời gian nạp & sinh văn bản (Streaming `think=False`, `num_ctx=2048`, `keep_alive="10m"`):**
  - Thời gian nạp model (`load_duration`): `7814.9 ms`
  - Time-To-First-Token (`TTFT`): `11524.9 ms` (`11.52 s`)
  - Sinh token (`eval_duration`): `8706.9 ms` ở tốc độ `11.8 tokens/s` (Tổng thời gian Streaming `20.23 s`)
  - Phân tích JSON cảnh báo nền khi mô hình đã ấm (`alert_json_latency`): `21.42 s`
- **Kết luận trung thực:** Trên phần cứng có VRAM hạn chế (~2 GB), mô hình 4B chạy chia tải CPU/GPU mất khoảng `11–21 giây` cho mỗi lượt suy luận đầy đủ — **không thể** đạt `< 5s` như kỳ vọng lý tưởng trên GPU mạnh. Vì vậy, thiết kế tách Detection Engine (`~18 ms`) khỏi LLM Worker bất đồng bộ, kết hợp tắt chế độ thinking mặc định (`think=False`), giới hạn ngữ cảnh (`num_ctx=2048`), giữ mô hình ấm (`keep_alive="10m"`), NDJSON Streaming trên `QThread` và nút **Dừng** là giải pháp kiến trúc đúng đắn để giao diện Desktop luôn phản hồi mượt mà.
