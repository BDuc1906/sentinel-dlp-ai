"""Đọc và trích xuất văn bản có cấu trúc từ file (txt/csv/tsv/json/docx/xlsx/pdf/zip/image).

Hỗ trợ xử lý tường minh các trường hợp biên: tệp quá lớn, tệp lỗi cấu trúc, tệp mã hóa, định dạng không hỗ trợ.
"""
import csv
from dataclasses import dataclass
import io
import json
import zipfile
from pathlib import Path
from typing import Any, List, Optional, Tuple

TEXT_EXT = {".txt", ".csv", ".tsv", ".md", ".json", ".log", ".xml", ".html", ".ini",
            ".cfg", ".yaml", ".yml", ".sql", ".env", ".pem", ".key", ".pub", ".conf"}
DOC_EXT = {".docx", ".xlsx", ".xlsm"}
ARCHIVE_EXT = {".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2"}
IMAGE_EXT = {".png", ".jpg", ".jpeg", ".bmp"}
SCAN_EXT = TEXT_EXT | DOC_EXT | {".zip", ".pdf"} | IMAGE_EXT


@dataclass
class ExtractionResult:
    """Kết quả trích xuất nội dung tệp tin kèm trạng thái và thông tin lỗi."""
    text: str
    status: str  # ok | empty | too_large | unsupported | encrypted | corrupted | error
    format: str = ""
    error: str = ""
    truncated: bool = False


def calculate_entropy(data: bytes) -> float:
    """Tính Shannon Entropy (0.0 - 8.0) của một chuỗi byte."""
    if not data:
        return 0.0
    import math
    from collections import Counter
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def file_entropy(path, max_bytes=65536) -> float:
    """Đo entropy của 64KB đầu tệp để phát hiện mã hóa/nén."""
    try:
        with open(path, "rb") as f:
            chunk = f.read(max_bytes)
            return calculate_entropy(chunk)
    except Exception:
        return 0.0


def _decode_text_bytes(raw: bytes) -> Tuple[str, bool]:
    """Giải mã byte văn bản an toàn với UTF-8/UTF-16/CP1258; phát hiện dữ liệu nhị phân hỏng."""
    if not raw:
        return "", False
    if b"\x00" in raw and not raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "", True
    for enc in ("utf-8-sig", "utf-8", "utf-16", "cp1258"):
        try:
            return raw.decode(enc), False
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace"), False


def _format_csv_text(raw_text: str, delimiter: str = ",") -> str:
    """Chuyển đổi CSV/TSV thành các dòng có gắn tên cột để nhận diện PII theo ngữ cảnh."""
    reader = csv.reader(io.StringIO(raw_text), delimiter=delimiter)
    rows = list(reader)
    if not rows:
        return ""
    header = [h.strip() for h in rows[0]]
    use_header = len(rows) >= 2 and any(any(ch.isalpha() for ch in h) for h in header)
    if not use_header:
        return "\n".join(" | ".join(c for c in row) for row in rows)

    lines: List[str] = [" | ".join(header)]
    for row in rows[1:]:
        pairs = []
        for idx, val in enumerate(row):
            col = header[idx] if idx < len(header) and header[idx] else f"col_{idx}"
            val_s = val.strip()
            if val_s:
                pairs.append(f"{col}: {val_s}")
        if pairs:
            lines.append(" | ".join(pairs))
    return "\n".join(lines)


def _flatten_json(obj: Any, prefix: str = "", out: Optional[List[str]] = None) -> List[str]:
    if out is None:
        out = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_name = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, (dict, list)):
                _flatten_json(v, key_name, out)
            elif v is not None:
                # Giữ phân cấp khóa bằng khoảng trắng để hỗ trợ regex ngữ cảnh mà không nhân đôi dòng
                ctx_key = key_name.replace(".", " ").replace("[", " ").replace("]", "")
                out.append(f"{ctx_key}: {v}")
    elif isinstance(obj, list):
        for item in obj:
            _flatten_json(item, prefix, out)
    elif obj is not None:
        out.append(f"{prefix}: {obj}" if prefix else str(obj))
    return out


def _ocr_image(path):
    """Trích xuất văn bản từ ảnh qua Windows native OCR engine."""
    import subprocess
    import sys
    from shared.paths import get_resource_path

    ocr_script = get_resource_path("scripts", "ocr_win.ps1")
    if not ocr_script.exists():
        return ""
    try:
        cmd = [
            "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
            "-File", str(ocr_script), "-ImagePath", str(path)
        ]
        creation_flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=10, creationflags=creation_flags)
        if res.returncode == 0:
            return res.stdout.strip()
    except Exception:
        pass
    return ""


def _docx(fobj):
    from docx import Document
    d = Document(fobj)
    parts = [p.text for p in d.paragraphs]
    for t in d.tables:
        for row in t.rows:
            parts.append(" | ".join(c.text for c in row.cells))
    return "\n".join(parts)


def _xlsx(fobj, max_cells=20000):
    import openpyxl
    wb = openpyxl.load_workbook(fobj, read_only=True, data_only=True)
    parts, n = [], 0
    for ws in wb.worksheets:
        for row in ws.iter_rows(values_only=True):
            parts.append(" | ".join("" if v is None else str(v) for v in row))
            n += len(row)
            if n > max_cells:
                return "\n".join(parts)
    return "\n".join(parts)


def _pdf(fobj, max_pages=50):
    """Văn bản trong PDF có lớp chữ (pypdf). PDF mã hóa trả về trạng thái encrypted."""
    try:
        from pypdf import PdfReader
    except ImportError:
        return "", "missing_pypdf"
    r = PdfReader(fobj)
    if r.is_encrypted:
        return "", "encrypted"
    parts = []
    for page in r.pages[:max_pages]:
        parts.append(page.extract_text() or "")
    return "\n".join(parts), "ok"


def _zip(fobj, max_members=50, max_member_mb=2):
    parts = []
    with zipfile.ZipFile(fobj) as z:
        names = z.namelist()
        if "word/document.xml" in names:
            fobj.seek(0)
            return _docx(fobj)
        if "xl/workbook.xml" in names:
            fobj.seek(0)
            return _xlsx(fobj)
        for info in z.infolist()[:max_members]:
            if info.is_dir() or info.file_size > max_member_mb * 1024 * 1024:
                continue
            ext = Path(info.filename).suffix.lower()
            data = z.read(info)
            if ext in TEXT_EXT:
                txt, is_bin = _decode_text_bytes(data)
                if not is_bin and txt:
                    if ext in (".csv", ".tsv"):
                        txt = _format_csv_text(txt, delimiter="\t" if ext == ".tsv" else ",")
                    elif ext == ".json":
                        try:
                            txt = "\n".join(_flatten_json(json.loads(txt)))
                        except Exception:
                            pass
                    parts.append(txt)
            elif ext in (".docx", ".xlsx", ".pdf"):
                try:
                    if ext == ".pdf":
                        txt, st = _pdf(io.BytesIO(data))
                        if st == "ok" and txt:
                            parts.append(txt)
                    else:
                        fn = {".docx": _docx, ".xlsx": _xlsx}[ext]
                        parts.append(fn(io.BytesIO(data)))
                except Exception:
                    pass
    return "\n".join(parts)


def extract_text(path, max_mb=20, force=False, max_chars=2_000_000) -> ExtractionResult:
    """Trích xuất văn bản kèm trạng thái xử lý lỗi/quá lớn/không hỗ trợ."""
    p = Path(path)
    ext = p.suffix.lower()
    try:
        if not p.is_file():
            return ExtractionResult("", "error", ext, "Tệp không tồn tại hoặc không phải tệp thường")
        size = p.stat().st_size
        if size == 0:
            return ExtractionResult("", "empty", ext, "Tệp rỗng (0 bytes)")
        if size > max_mb * 1024 * 1024:
            return ExtractionResult(
                "",
                "too_large",
                ext,
                f"Kích thước tệp ({size / (1024 * 1024):.1f} MB) vượt giới hạn quét {max_mb} MB",
            )

        if ext in IMAGE_EXT:
            ocr_txt = _ocr_image(p)
            return ExtractionResult(
                ocr_txt[:max_chars],
                "ok" if ocr_txt else "empty",
                ext,
                "" if ocr_txt else "Không trích xuất được chữ từ ảnh",
                len(ocr_txt) > max_chars,
            )

        if not force and ext not in SCAN_EXT:
            return ExtractionResult("", "unsupported", ext, f"Định dạng chưa được hỗ trợ quét nội dung: {ext or '(không có đuôi)'}")

        with open(p, "rb") as f:
            head = f.read(4)
            f.seek(0)

            if ext == ".pdf" or (force and head == b"%PDF"):
                try:
                    txt, st = _pdf(f)
                    if st == "encrypted":
                        return ExtractionResult("", "encrypted", ".pdf", "Tệp PDF được đặt mật khẩu mã hóa")
                    if st != "ok":
                        return ExtractionResult("", "error", ".pdf", "Thiếu thư viện pypdf để đọc PDF")
                    truncated = len(txt) > max_chars
                    return ExtractionResult(txt[:max_chars], "ok" if txt.strip() else "empty", ".pdf", "", truncated)
                except Exception as exc:
                    return ExtractionResult("", "corrupted", ".pdf", f"Tệp PDF hỏng cấu trúc: {exc}")

            if ext in (".docx", ".zip", ".xlsx", ".xlsm") or (force and head == b"PK\x03\x04"):
                try:
                    if ext == ".docx":
                        txt = _docx(f)
                        fmt = ".docx"
                    elif ext in (".xlsx", ".xlsm"):
                        txt = _xlsx(f)
                        fmt = ext
                    else:
                        txt = _zip(f)
                        fmt = ".zip"
                    truncated = len(txt) > max_chars
                    return ExtractionResult(txt[:max_chars], "ok" if txt.strip() else "empty", fmt, "", truncated)
                except Exception as exc:
                    return ExtractionResult("", "corrupted", ext or ".zip", f"Tệp nén/Office hỏng cấu trúc: {exc}")

            if ext in TEXT_EXT or force:
                raw_limit = max_chars * 4  # đọc đủ byte cho UTF-8 đa byte rồi cắt theo ký tự
                raw = f.read(raw_limit)
                txt, is_binary = _decode_text_bytes(raw)
                if is_binary:
                    return ExtractionResult("", "corrupted", ext, "Phát hiện byte nhị phân không hợp lệ trong tệp văn bản")
                err_msg = ""
                if ext in (".csv", ".tsv"):
                    try:
                        txt = _format_csv_text(txt, delimiter="\t" if ext == ".tsv" else ",")
                    except Exception as exc:
                        err_msg = f"CSV parse fallback: {exc}"
                elif ext == ".json":
                    try:
                        parsed = json.loads(txt)
                        flat_lines = _flatten_json(parsed)
                        txt = "\n".join(flat_lines)
                    except Exception as exc:
                        err_msg = f"JSON không hợp lệ (đã quét văn bản thô): {exc}"
                truncated = len(txt) > max_chars
                txt = txt[:max_chars]
                return ExtractionResult(txt, "ok" if txt.strip() else "empty", ext, err_msg, truncated)

        return ExtractionResult("", "unsupported", ext, f"Định dạng không hỗ trợ: {ext}")
    except Exception as exc:
        return ExtractionResult("", "error", ext, f"Lỗi đọc tệp: {exc}")


def read_text(path, max_mb=20, force=False, max_chars=2_000_000):
    """Trả về văn bản của file, hoặc "" nếu không đọc được.

    force=True: bỏ qua đuôi file, nhận diện theo nội dung (dùng khi file bị đổi đuôi).
    """
    return extract_text(path, max_mb=max_mb, force=force, max_chars=max_chars).text
