import tempfile
import unittest
import zipfile
from pathlib import Path

from agent.detectors import scan_text
from agent.file_extractor import calculate_entropy, file_entropy, read_text


def make_pdf(text):
    """PDF tối thiểu 1 trang, chữ Helvetica (chỉ ASCII), đủ để thử đọc văn bản."""
    stream = f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode("latin-1")
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
            b"/Resources << /Font << /F1 5 0 R >> >> >>",
            b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    out, offs = bytearray(b"%PDF-1.4\n"), []
    for i, o in enumerate(objs, 1):
        offs.append(len(out))
        out += f"{i} 0 obj\n".encode() + o + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode()
    for o in offs:
        out += f"{o:010d} 00000 n \n".encode()
    out += f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    return bytes(out)


class TestExtractor(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def test_pdf_text_scanned_for_pii(self):
        f = self.tmp / "ho_so.pdf"
        f.write_bytes(make_pdf("CCCD: 001203456789 Email: a.b@gmail.com"))
        c = scan_text(read_text(f))["counts"]
        self.assertEqual(c, {"cccd": 1, "email": 1})

    def test_pdf_renamed_detected_by_content(self):
        f = self.tmp / "ho_so.dat"
        f.write_bytes(make_pdf("CCCD: 001203456789"))
        self.assertEqual(read_text(f), "")                       # không ép: đuôi lạ bị bỏ qua
        self.assertIn("001203456789", read_text(f, force=True))   # file_moved: nhận diện theo nội dung

    def test_pdf_inside_zip(self):
        z = self.tmp / "a.zip"
        with zipfile.ZipFile(z, "w") as zf:
            zf.writestr("x.pdf", make_pdf("CCCD: 001203456789"))
        self.assertIn("cccd", scan_text(read_text(z))["counts"])

    def test_broken_pdf_returns_empty(self):
        f = self.tmp / "hong.pdf"
        f.write_bytes(b"%PDF-1.4 khong phai pdf that")
        self.assertEqual(read_text(f), "")

    def test_entropy(self):
        # Văn bản thường có entropy thấp (khoảng 3.0 - 5.0)
        low_data = b"hello world hello world hello world 1234567890" * 50
        self.assertLess(calculate_entropy(low_data), 5.5)

        # Dữ liệu ngẫu nhiên hoặc mã hóa có entropy rất cao (gần 8.0)
        import os
        high_data = os.urandom(4096)
        self.assertGreater(calculate_entropy(high_data), 7.6)

        # Đo entropy từ file
        f_path = self.tmp / "random.bin"
        f_path.write_bytes(high_data)
        self.assertGreater(file_entropy(f_path), 7.6)


if __name__ == "__main__":
    unittest.main()
