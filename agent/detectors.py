"""Phát hiện dữ liệu cá nhân (PII) kiểu Việt Nam: regex + kiểm tra hợp lệ.

Nguyên tắc: không bao giờ lưu giá trị gốc, chỉ lưu số lượng và bản đã che.
"""
import re
from datetime import date

# Mã tỉnh/thành trong 3 chữ số đầu của CCCD 12 số (danh sách gần đúng, cần đối chiếu
# quy định hiện hành khi viết báo cáo).
PROVINCE_CODES = {
    "001", "002", "004", "006", "008", "010", "011", "012", "014", "015", "017", "019",
    "020", "022", "024", "025", "026", "027", "030", "031", "033", "034", "035", "036",
    "037", "038", "040", "042", "044", "045", "046", "048", "049", "051", "052", "054",
    "056", "058", "060", "062", "064", "066", "067", "068", "070", "072", "074", "075",
    "077", "079", "080", "082", "083", "084", "086", "087", "089", "091", "092", "093",
    "094", "095", "096",
}
CURRENT_YY = date.today().year % 100

WEIGHTS = {
    "card": 35, "secret": 35, "api_key": 35, "db_uri": 35,
    "cccd": 30, "payroll": 30, "cmnd": 25, "bank": 20,
    "mst": 15, "phone": 8, "email": 4,
}
LABELS = {
    "card": "Số thẻ ngân hàng", "secret": "Mật khẩu/khóa bí mật",
    "api_key": "Khóa API (API Key)", "db_uri": "Chuỗi kết nối CSDL (Database URI)",
    "cccd": "CCCD (12 số)", "payroll": "Bảng lương / Dữ liệu tài chính",
    "cmnd": "CMND (9 số)", "bank": "Số tài khoản",
    "mst": "Mã số thuế", "phone": "Số điện thoại", "email": "Email",
}

RE_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
RE_PHONE = re.compile(
    r"(?<![\d+])(?:\+?84|0)(?:3[2-9]|5[2689]|7[06-9]|8[1-9]|9\d)(?:[\s.\-]?\d){7}(?!\d)")
RE_CCCD = re.compile(r"(?<!\d)\d{12}(?!\d)")
RE_CARD = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
RE_CMND = re.compile(
    r"(?i)(?:cmnd|cmt|chứng minh(?: nhân dân| thư)?)\D{0,15}?(\d{9})(?!\d)")
RE_MST = re.compile(r"(?i)(?:\bmst\b|mã số thuế)\D{0,15}?(\d{10}(?:-?\d{3})?)(?!\d)")
RE_BANK = re.compile(
    r"(?i)(?:\bstk\b|số tài khoản|so tai khoan|số tk|account number)\D{0,15}?(\d{8,16})(?!\d)")
RE_SECRET = re.compile(
    r"(?i)-----BEGIN [A-Z ]*PRIVATE KEY-----|"
    r"(?:passwd|password|mật khẩu|mat khau)\s*[:=]\s*\S{6,}")
RE_API_KEY = re.compile(
    r"\b(?:sk-proj-[A-Za-z0-9_-]{30,}|sk-[a-zA-Z0-9]{32,}|"
    r"ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,}|"
    r"(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])|AIza[0-9A-Za-z-_]{35}|"
    r"xox[baprs]-[0-9a-zA-Z]{10,48})\b")
RE_DB_URI = re.compile(
    r"(?i)\b(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|redis)://[a-zA-Z0-9_.%-]+:[^@\s]{3,}@[a-zA-Z0-9_.-]+(?::\d+)?(?:/[a-zA-Z0-9_.-]*)?")
RE_PAYROLL_DOC = re.compile(
    r"(?i)\b(?:bảng lương|bang luong|bảng thanh toán tiền lương|bảng thanh toán lương)\b")
RE_PAYROLL_TERMS = re.compile(
    r"(?i)\b(lương cơ bản|luong co ban|thực nhận|thuc nhan|bhxh|thuế tncn|thue tncn|phụ cấp|phu cap|thưởng tết|thuong tet|khấu trừ)\b")


def luhn_ok(num):
    total, alt = 0, False
    for ch in reversed(num):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def _card_prefix_ok(d):
    n = len(d)
    if d[0] == "4" and n in (13, 16, 19):
        return True
    if n == 16 and (51 <= int(d[:2]) <= 55 or 2221 <= int(d[:4]) <= 2720):
        return True
    if n == 15 and d[:2] in ("34", "37"):
        return True
    if n in (16, 19) and d.startswith(("9704", "62")):
        return True
    return n == 16 and d.startswith("35")


def _cccd_ok(s):
    """3 số đầu = mã tỉnh; số thứ 4 = giới tính + thế kỷ (0-3 đến hiện tại); 2 số = năm sinh."""
    if s[:3] not in PROVINCE_CODES:
        return False
    c, yy = int(s[3]), int(s[4:6])
    if c > 3:
        return False
    return not (c >= 2 and yy > CURRENT_YY)


def mask(kind, value):
    if kind == "secret":
        return "[đã che]"
    if kind == "payroll":
        return "[Bảng lương / Dữ liệu tài chính]"
    if kind == "db_uri":
        return re.sub(r"://([^:]+):([^@]+)@", r"://\1:***@", value)
    if kind == "api_key":
        v = re.sub(r"\s", "", value)
        if len(v) > 8:
            return f"{v[:4]}***{v[-4:]}"
        return "[đã che]"
    if kind == "email":
        name, _, dom = value.partition("@")
        return name[:1] + "***@" + dom
    v = re.sub(r"\s", "", value)
    return "*" * max(0, len(v) - 3) + v[-3:]


def sensitivity(counts):
    """0-100: mỗi loại tính tối đa 3 lần xuất hiện."""
    return min(100, sum(WEIGHTS[k] * min(v, 3) for k, v in counts.items()))


def scan_text(text, max_samples=3):
    counts, samples, used = {}, {}, []

    def free(a, b):
        return all(b <= x or a >= y for x, y in used)

    def add(kind, a, b, val):
        used.append((a, b))
        counts[kind] = counts.get(kind, 0) + 1
        lst = samples.setdefault(kind, [])
        if len(lst) < max_samples:
            lst.append(mask(kind, val))

    for m in RE_SECRET.finditer(text):
        add("secret", m.start(), m.end(), m.group())
    for m in RE_API_KEY.finditer(text):
        if free(m.start(), m.end()):
            add("api_key", m.start(), m.end(), m.group())
    for m in RE_DB_URI.finditer(text):
        if free(m.start(), m.end()):
            add("db_uri", m.start(), m.end(), m.group())
    for m in RE_CARD.finditer(text):
        digits = re.sub(r"\D", "", m.group())
        if (13 <= len(digits) <= 19 and _card_prefix_ok(digits) and luhn_ok(digits)
                and free(m.start(), m.end())):
            add("card", m.start(), m.end(), digits)
    for kind, rx in (("cmnd", RE_CMND), ("mst", RE_MST), ("bank", RE_BANK)):
        for m in rx.finditer(text):
            a, b = m.span(1)
            if free(a, b):
                add(kind, a, b, m.group(1))
    for m in RE_CCCD.finditer(text):
        if _cccd_ok(m.group()) and free(m.start(), m.end()):
            add("cccd", m.start(), m.end(), m.group())
    for m in RE_PHONE.finditer(text):
        if free(m.start(), m.end()):
            add("phone", m.start(), m.end(), m.group())
    for m in RE_EMAIL.finditer(text):
        if free(m.start(), m.end()):
            add("email", m.start(), m.end(), m.group())

    p_doc = RE_PAYROLL_DOC.search(text)
    p_terms = set(m.group().lower() for m in RE_PAYROLL_TERMS.finditer(text))
    if p_doc or len(p_terms) >= 2:
        m_span = p_doc.span() if p_doc else (0, min(len(text), 50))
        add("payroll", m_span[0], m_span[1], "[Bảng lương doanh nghiệp]")

    return {"counts": counts, "samples": samples, "sensitivity": sensitivity(counts)}
