"""Tạo thư mục thử nghiệm data/sandbox với tệp chứa dữ liệu GIẢ để demo agent.

Chạy:  python -m eval.make_sample_data
Sau đó trỏ "watch_dirs" trong config.json vào data/sandbox rồi chạy agent.
"""
import zipfile

from agent.config import ROOT

from .synth import gen_card, gen_cccd, gen_email, gen_phone, rng


def main():
    r = rng(7)
    box = ROOT / "data" / "sandbox"
    box.mkdir(parents=True, exist_ok=True)
    rows = ["ho_ten,cccd,sdt,email,so_the"]
    for i in range(20):
        rows.append(f"Nguyen Van {chr(65 + i)},{gen_cccd(r)},{gen_phone(r)},{gen_email(r)},{gen_card(r)}")
    (box / "khach_hang.csv").write_text("\n".join(rows), encoding="utf-8")
    (box / "ghi_chu.txt").write_text("Họp thứ Hai lúc 9h. Không có thông tin nhạy cảm.", encoding="utf-8")
    (box / "lien_he.txt").write_text(f"Liên hệ: {gen_phone(r)}, {gen_email(r)}", encoding="utf-8")
    with zipfile.ZipFile(box / "mau_nen.zip", "w") as z:
        z.write(box / "khach_hang.csv", "khach_hang.csv")
    print(f"Đã tạo dữ liệu giả trong {box}")
    print("Thử: copy khach_hang.csv sang file mới, nén zip, đổi đuôi .csv -> .dat để thấy cảnh báo.")


if __name__ == "__main__":
    main()
