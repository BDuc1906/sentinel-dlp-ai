"""Đọc nội dung văn bản từ file (txt/csv/docx/xlsx/zip) để quét PII."""
import io
import zipfile
from pathlib import Path

TEXT_EXT = {".txt", ".csv", ".tsv", ".md", ".json", ".log", ".xml", ".html", ".ini",
            ".cfg", ".yaml", ".yml", ".sql", ".env", ".pem", ".key", ".pub", ".conf"}
DOC_EXT = {".docx", ".xlsx", ".xlsm"}
ARCHIVE_EXT = {".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2"}
IMAGE_EXT = {".png", ".jpg", ".jpeg", ".bmp"}
SCAN_EXT = TEXT_EXT | DOC_EXT | {".zip", ".pdf"} | IMAGE_EXT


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


def _ocr_image(path):
    """Trích xuất văn bản từ ảnh qua Windows native OCR engine."""
    import subprocess
    ocr_script = Path(__file__).resolve().parent.parent / "scripts" / "ocr_win.ps1"
    if not ocr_script.exists():
        return ""
    try:
        cmd = [
            "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
            "-File", str(ocr_script), "-ImagePath", str(path)
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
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
    """Văn bản trong PDF có lớp chữ (pypdf). PDF scan/ảnh trả về rỗng vì chưa có OCR."""
    try:
        from pypdf import PdfReader
    except ImportError:
        return ""
    r = PdfReader(fobj)
    if r.is_encrypted:
        return ""
    parts = []
    for page in r.pages[:max_pages]:
        parts.append(page.extract_text() or "")
    return "\n".join(parts)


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
                parts.append(data.decode("utf-8", errors="ignore"))
            elif ext in (".docx", ".xlsx", ".pdf"):
                try:
                    fn = {".docx": _docx, ".xlsx": _xlsx, ".pdf": _pdf}[ext]
                    parts.append(fn(io.BytesIO(data)))
                except Exception:
                    pass
    return "\n".join(parts)


def read_text(path, max_mb=20, force=False, max_chars=2_000_000):
    """Trả về văn bản của file, hoặc "" nếu không đọc được.

    force=True: bỏ qua đuôi file, nhận diện theo nội dung (dùng khi file bị đổi đuôi).
    """
    p = Path(path)
    try:
        if not p.is_file() or p.stat().st_size > max_mb * 1024 * 1024:
            return ""
        ext = p.suffix.lower()
        if ext in IMAGE_EXT:
            return _ocr_image(p)
        with open(p, "rb") as f:
            head = f.read(4)
            f.seek(0)
            if ext == ".pdf" or (force and head == b"%PDF"):
                return _pdf(f)
            if ext in (".docx", ".zip") or ext in (".xlsx", ".xlsm") or (
                    force and head == b"PK\x03\x04"):
                if ext == ".docx":
                    return _docx(f)
                if ext in (".xlsx", ".xlsm"):
                    return _xlsx(f)
                return _zip(f)
            if ext in TEXT_EXT or force:
                return f.read(max_chars).decode("utf-8", errors="ignore")
    except Exception:
        return ""
    return ""
