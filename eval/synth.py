"""Sinh dữ liệu GIẢ (hợp lệ về cấu trúc) để kiểm thử và đánh giá bộ phát hiện."""
import random

from agent.detectors import CURRENT_YY, PROVINCE_CODES, luhn_ok

PROVINCES = sorted(PROVINCE_CODES)


def gen_cccd(r):
    c = r.choice([0, 1, 2, 3])
    yy = r.randint(0, 99) if c < 2 else r.randint(0, CURRENT_YY)
    return f"{r.choice(PROVINCES)}{c}{yy:02d}{r.randint(0, 999999):06d}"


def gen_phone(r, sep=False):
    pre = r.choice(["032", "035", "038", "039", "052", "056", "058", "070", "076", "079",
                    "081", "085", "088", "090", "091", "093", "096", "098", "097"])
    rest = f"{r.randint(0, 9999999):07d}"
    if sep:
        return f"{pre}{rest[0]} {rest[1:4]} {rest[4:]}"
    return pre + rest


def gen_card(r):
    kind = r.choice(["visa", "mc", "napas", "amex"])
    if kind == "visa":
        base = "4" + "".join(str(r.randint(0, 9)) for _ in range(14))
    elif kind == "mc":
        base = str(r.randint(51, 55)) + "".join(str(r.randint(0, 9)) for _ in range(13))
    elif kind == "napas":
        base = "9704" + "".join(str(r.randint(0, 9)) for _ in range(11))
    else:
        base = r.choice(["34", "37"]) + "".join(str(r.randint(0, 9)) for _ in range(12))
    for d in range(10):
        if luhn_ok(base + str(d)):
            return base + str(d)


def gen_email(r):
    return f"{r.choice(['nguyen.van.a', 'tranthib', 'le_c', 'pham.d99'])}{r.randint(1, 999)}@" \
           f"{r.choice(['gmail.com', 'outlook.com', 'example.vn'])}"


def gen_address(r):
    streets = ["Nguyễn Trãi", "Lê Lợi", "Trần Hưng Đạo", "Nguyễn Văn Linh", "Cầu Giấy", "Lý Thường Kiệt"]
    wards = ["Phường Bến Nghé", "Phường Dịch Vọng", "Phường Hải Châu 1", "Phường Thượng Đình"]
    cities = ["Quận 1, TP. Hồ Chí Minh", "Quận Cầu Giấy, Hà Nội", "Quận Hải Châu, Đà Nẵng"]
    return f"Số {r.randint(10, 450)} đường {r.choice(streets)}, {r.choice(wards)}, {r.choice(cities)}"


def gen_digits(r, n):
    return "".join(str(r.randint(0, 9)) for _ in range(n))


FILLER = ["Biên bản họp tuần này gồm các nội dung chính sau.",
          "Vui lòng xem lại hợp đồng và phản hồi trước thứ Sáu.",
          "Danh sách học viên lớp Python cơ bản đã được cập nhật.",
          "Doanh thu quý 3 tăng so với cùng kỳ năm trước.",
          "Ghi chú: cần đặt lịch bảo trì máy chủ vào cuối tuần."]


def positive_doc(r, kind):
    """Trả về (văn bản, tập loại PII thật sự có)."""
    f = r.choice(FILLER)
    if kind == "cccd":
        return f"{f}\nSố CCCD: {gen_cccd(r)}\n", {"cccd"}
    if kind == "phone":
        return f"{f}\nLiên hệ: {gen_phone(r, sep=r.random() < 0.4)}\n", {"phone"}
    if kind == "card":
        c = gen_card(r)
        if r.random() < 0.5 and len(c) == 16:
            c = " ".join(c[i:i + 4] for i in range(0, 16, 4))
        return f"{f}\nThẻ thanh toán: {c}\n", {"card"}
    if kind == "email":
        return f"{f}\nEmail: {gen_email(r)}\n", {"email"}
    if kind == "cmnd":
        return f"{f}\nCMND: {gen_digits(r, 9)}\n", {"cmnd"}
    if kind == "mst":
        return f"{f}\nMã số thuế: {gen_digits(r, 10)}\n", {"mst"}
    if kind == "bank":
        return f"{f}\nSố tài khoản: {gen_digits(r, r.randint(9, 14))}\n", {"bank"}
    if kind == "secret":
        return f"{f}\npassword = {gen_digits(r, 4)}Xy!{gen_digits(r, 4)}\n", {"secret"}
    if kind == "api_key":
        key = "".join(r.choice("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") for _ in range(40))
        return f"{f}\nOPENAI_API_KEY=sk-proj-{key}\n", {"api_key"}
    if kind == "db_uri":
        pw = "".join(r.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(10))
        return f"{f}\nDATABASE_URL=postgres://admin:{pw}@10.0.0.1:5432/core_db\n", {"db_uri"}
    if kind == "address":
        return f"{f}\nĐịa chỉ thường trú: {gen_address(r)}\n", {"address"}
    if kind == "payroll":
        return f"{f}\nBảng thanh toán tiền lương tháng {r.randint(1, 12)}: Lương cơ bản, BHXH và Thực nhận.\n", {"payroll"}
    raise ValueError(kind)


def negative_doc(r):
    """Văn bản KHÔNG chứa PII nhưng có nhiều số dễ nhầm."""
    f = r.choice(FILLER)
    trap = r.choice([
        f"Mã đơn hàng: DH{gen_digits(r, 10)}",
        f"Số lô: {gen_digits(r, 12)}",                       # 12 số ngẫu nhiên
        f"Mã giao dịch: {gen_digits(r, 16)}",                # 16 số ngẫu nhiên
        f"Ngày {r.randint(1, 28):02d}/{r.randint(1, 12):02d}/20{r.randint(10, 26)}",
        f"Phiên bản {r.randint(1, 9)}.{r.randint(0, 20)}.{r.randint(0, 99)}",
        f"Địa chỉ IP máy chủ: 192.168.{r.randint(0, 255)}.{r.randint(1, 254)}",
        f"Timestamp: {1_600_000_000_000 + r.randint(0, 99_999_999_999)}",
        f"Tổng tiền: {r.randint(1, 999)}.{r.randint(0, 999):03d}.{r.randint(0, 999):03d} đồng",
        f"Số tờ khai: {gen_digits(r, 10)}",                   # 10 số không có ngữ cảnh MST
        "Hotline hỗ trợ: 1900 1234",
        "Ghi chú không có thông tin nhạy cảm.",
    ])
    return f"{f}\n{trap}\n", set()


def rng(seed=2026):
    return random.Random(seed)
