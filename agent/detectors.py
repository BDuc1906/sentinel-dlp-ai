"""Phát hiện dữ liệu cá nhân (PII) kiểu Việt Nam: Regex + Checksum + Ngữ cảnh (Contextual Detection).

Nguyên tắc: không bao giờ lưu hoặc ghi log giá trị gốc, chỉ lưu số lượng và bản đã che (masking).
"""
import math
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
    "mst": 15, "address": 12, "phone": 8, "email": 4,
}
LABELS = {
    "card": "Số thẻ ngân hàng", "secret": "Mật khẩu/khóa bí mật",
    "api_key": "Khóa API (API Key)", "db_uri": "Chuỗi kết nối CSDL (Database URI)",
    "cccd": "CCCD (12 số)", "payroll": "Bảng lương / Dữ liệu tài chính",
    "cmnd": "CMND (9 số)", "bank": "Số tài khoản",
    "mst": "Mã số thuế", "address": "Địa chỉ cá nhân",
    "phone": "Số điện thoại", "email": "Email",
}

RE_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
RE_PHONE = re.compile(
    r"(?<![\d+])(?:\+?84[\s.\-]?|0)(?:3[2-9]|5[2689]|7[06-9]|8[1-9]|9\d)(?:[\s.\-]?\d){7}(?!\d)"
)
RE_CCCD = re.compile(r"(?<!\d)\d{12}(?!\d)")
RE_CARD = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
RE_CMND = re.compile(
    r"(?i)(?:cmnd|cmt|chứng minh(?: nhân dân| thư)?)\D{0,15}?(\d{9})(?!\d)"
)
RE_MST = re.compile(r"(?i)(?:\bmst\b|mã số thuế|ma so thue)\D{0,15}?(\d{10}(?:-?\d{3})?)(?!\d)")
RE_BANK = re.compile(
    r"(?i)(?:\bstk\b|số tài khoản|so[_\s]*tai[_\s]*khoan|số tk|so[_\s]*tk|tài khoản ngân hàng|bank[_\s]*account|account[_\s]*number)\D{0,15}?(\d{8,16})(?!\d)"
)
RE_SECRET = re.compile(
    r"(?i)-----BEGIN [A-Z ]*PRIVATE KEY-----|"
    r"(?:passwd|password|mật khẩu|mat khau|secret_key|client_secret|jwt_secret|private_key)\s*[:=]\s*['\"]?([^\s'\",}]{6,})['\"]?"
)
RE_API_KEY = re.compile(
    r"\b(?:"
    r"sk-proj-[A-Za-z0-9_-]{30,}|sk-[a-zA-Z0-9]{32,}|"
    r"sk_live_[A-Za-z0-9]{20,}|rk_live_[A-Za-z0-9]{20,}|"
    r"ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,}|"
    r"glpat-[A-Za-z0-9_-]{20,}|"
    r"(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])|AIza[0-9A-Za-z-_]{35}|"
    r"xox[baprs]-[0-9a-zA-Z-]{10,64}|"
    r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r")\b"
    r"|(?i:\bBearer\s+([A-Za-z0-9._\-]{24,}))"
)
RE_DB_URI = re.compile(
    r"(?i)\b(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|redis)://[a-zA-Z0-9_.%-]+:[^@\s]{3,}@[a-zA-Z0-9_.-]+(?::\d+)?(?:/[a-zA-Z0-9_.-]*)?"
)
RE_PAYROLL_DOC = re.compile(
    r"(?i)\b(?:bảng lương|bang luong|bảng thanh toán tiền lương|bảng thanh toán lương)\b"
)
RE_PAYROLL_TERMS = re.compile(
    r"(?i)\b(lương cơ bản|luong[_\s]+co[_\s]+ban|thực nhận|thuc[_\s]+nhan|bhxh|thuế tncn|thue[_\s]+tncn|phụ cấp|phu[_\s]+cap|thưởng tết|thuong[_\s]+tet|khấu trừ|khau[_\s]+tru)\b"
)
RE_ADDRESS_CTX = re.compile(
    r"(?im)(?:địa chỉ(?:\s*(?:thường trú|tạm trú|liên hệ|nhà riêng|cư trú|cá nhân|trụ sở|văn phòng))?|dia[_\s]*chi|nơi ở(?:\s*hiện tại)?|hộ khẩu|thuong tru|tam tru|address)\s*[:=]\s*([^\n\r;|]{8,140})"
)
RE_ADDRESS_STRUCT = re.compile(
    r"(?i)\b(?:số|so)\s+\d+[A-Za-z0-9/\-]*(?:\s+ngõ\s+\d+)?\s+(?:đường|duong|phố|pho|ngõ|ngo|hẻm|hem|tổ|to)\s+[^,\n;|]{2,40},\s*"
    r"(?:phường|phuong|xã|xa|thị trấn|thi tran|p\.|x\.)\s*[^,\n;|]{2,35}"
    r"(?:,\s*(?:quận|quan|huyện|huyen|thị xã|thi xa|tp\.?|thành phố|thanh pho|q\.|h\.)\s*[^,\n;|]{2,40})?"
    r"(?:,\s*(?:tỉnh|tinh|tp\.?\s*[^,\n;|]{2,35}|thành phố\s+[^,\n;|]{2,35}|hà nội|ha noi|hồ chí minh|ho chi minh|đà nẵng|da nang|cần thơ|can tho|hải phòng|hai phong))?"
)

_CCCD_POSITIVE_CTX = re.compile(r"(?i)(?:cccd|căn cước|can cuoc|cmnd|công dân|citizen|id[_\s]*number)")
_CCCD_NEGATIVE_CTX = re.compile(
    r"(?i)(?:mã vận đơn|vận đơn|van[_\s]*don|tracking|mã đơn|đơn hàng|hóa đơn|hoa[_\s]*don|invoice|order[_\s]*(?:id|ref|no)?|mã lô|số lô|lô hàng|ma[_\s]*lo|lo[_\s]*hang|timestamp|unix|sha256|md5|imei|serial|mã giao dịch|giao dịch|transaction)"
)
_PHONE_NEGATIVE_CTX = re.compile(
    r"(?i)(?:mã đơn|đơn hàng|số lô|mã lô|ip|port|version|phiên bản|serial|imei|hotline\s*1[89]00)"
)
_ADDRESS_NON_PII = re.compile(
    r"(?i)^(?:https?://|localhost\b|127\.0\.0\.1|\d{1,3}(?:\.\d{1,3}){3}|[A-Za-z0-9._%+-]+@|0x[0-9a-f]+$|[0-9a-f]{2}(?::[0-9a-f]{2}){5}$)"
)
_ADDRESS_GEO_HINTS = re.compile(
    r"(?i)\b(?:phường|phuong|xã|xa|quận|quan|huyện|huyen|tỉnh|tinh|thành phố|thanh pho|tp\.|đường|duong|phố|pho|ngõ|ngo|hẻm|hem|thôn|thon|ấp|ap|khu phố|khu pho|hà nội|ha noi|hcm|hồ chí minh|ho chi minh|đà nẵng|da nang|cần thơ|can tho|hải phòng|hai phong|p\.|q\.)\b|\d+/"
)
_PLACEHOLDER_SECRET = re.compile(
    r"(?i)(?:placeholder|changeme|your[_-]|replace[_-]|<[^>]+>|xxxx+|\*{4,}|0{6,}|^password$|^secret$|^test_?secret$|_here)"
)


def _str_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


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


def _context_before(text: str, pos: int, window: int = 40) -> str:
    return text[max(0, pos - window):pos]


def _is_placeholder(val: str) -> bool:
    v = val.strip().strip("'\"")
    if not v or _PLACEHOLDER_SECRET.search(v):
        return True
    if len(set(v)) <= 2:
        return True
    return False


def mask(kind, value):
    if kind == "secret":
        return "[đã che]"
    if kind == "payroll":
        return "[Bảng lương / Dữ liệu tài chính]"
    if kind == "address":
        parts = [p.strip() for p in value.split(",") if p.strip()]
        if len(parts) >= 2:
            return f"***, {parts[-1]}"
        return "[địa chỉ đã che]"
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
    return min(100, sum(WEIGHTS.get(k, 10) * min(v, 3) for k, v in counts.items()))


def sensitivity_level(score: int) -> str:
    """Phân loại mức độ nhạy cảm PII theo 4 cấp chuẩn: low, medium, high, critical."""
    if score >= 80:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 20:
        return "medium"
    return "low"


def scan_text(text, max_samples=3):
    counts, samples, used, entities = {}, {}, [], []

    def free(a, b):
        return all(b <= x or a >= y for x, y in used)

    def add(kind, a, b, val):
        used.append((a, b))
        counts[kind] = counts.get(kind, 0) + 1
        masked_val = mask(kind, val)
        lst = samples.setdefault(kind, [])
        if len(lst) < max_samples:
            lst.append(masked_val)
        entities.append({"kind": kind, "start": int(a), "end": int(b), "masked": masked_val})

    for m in RE_SECRET.finditer(text):
        raw_val = m.group(1) if m.lastindex else m.group()
        if m.lastindex and _is_placeholder(raw_val):
            continue
        add("secret", m.start(), m.end(), m.group())

    for m in RE_API_KEY.finditer(text):
        val = m.group(1) if m.lastindex and m.group(1) else m.group()
        if _is_placeholder(val) or _str_entropy(val) < 2.6:
            continue
        if free(m.start(), m.end()):
            add("api_key", m.start(), m.end(), val)

    for m in RE_DB_URI.finditer(text):
        uri = m.group()
        pw_match = re.search(r"://[^:]+:([^@]+)@", uri)
        if pw_match and _is_placeholder(pw_match.group(1)):
            continue
        if free(m.start(), m.end()):
            add("db_uri", m.start(), m.end(), uri)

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
        ctx_before = _context_before(text, m.start())
        if _CCCD_NEGATIVE_CTX.search(ctx_before) and not _CCCD_POSITIVE_CTX.search(ctx_before):
            continue
        if _cccd_ok(m.group()) and free(m.start(), m.end()):
            add("cccd", m.start(), m.end(), m.group())

    for m in RE_PHONE.finditer(text):
        ctx_before = _context_before(text, m.start(), window=28)
        if _PHONE_NEGATIVE_CTX.search(ctx_before):
            continue
        if free(m.start(), m.end()):
            add("phone", m.start(), m.end(), m.group())

    for m in RE_EMAIL.finditer(text):
        if free(m.start(), m.end()):
            add("email", m.start(), m.end(), m.group())

    for m in RE_ADDRESS_CTX.finditer(text):
        raw_grp = m.group(1)
        val = raw_grp.strip().rstrip(",.")
        if _ADDRESS_NON_PII.search(val):
            continue
        if len(val) >= 10 and _ADDRESS_GEO_HINTS.search(val):
            lead_ws = len(raw_grp) - len(raw_grp.lstrip())
            a = m.start(1) + lead_ws
            b = a + len(val)
            if free(a, b):
                add("address", a, b, val)

    for m in RE_ADDRESS_STRUCT.finditer(text):
        if free(m.start(), m.end()):
            add("address", m.start(), m.end(), m.group())

    p_doc = RE_PAYROLL_DOC.search(text)
    p_terms = set(m.group().lower() for m in RE_PAYROLL_TERMS.finditer(text))
    if p_doc or len(p_terms) >= 2:
        m_span = p_doc.span() if p_doc else (0, min(len(text), 50))
        add("payroll", m_span[0], m_span[1], "[Bảng lương doanh nghiệp]")

    sens_score = sensitivity(counts)
    entities.sort(key=lambda e: (e["start"], e["end"]))
    return {
        "counts": counts,
        "samples": samples,
        "entities": entities,
        "sensitivity": sens_score,
        "sensitivity_level": sensitivity_level(sens_score),
    }
