"""Script điều khiển Demo trực tiếp các kịch bản rủi ro cho đồ án DLP Agent.

Hỗ trợ trình diễn trước Hội đồng hoặc quay video clip demo:
- Kịch bản 1: Nén tệp nhạy cảm (Luật R04 - Archive Sensitive Data)
- Kịch bản 2: Đổi đuôi ngụy trang tệp nhạy cảm (Luật R06 - Masquerading)
- Kịch bản 3: Sao chép dữ liệu ra USB / chép hàng loạt (Luật R02/R03)
- Kịch bản 4: Rò rỉ Khóa API & Chuỗi kết nối CSDL (Tệp .env - API Key/DB URI)
- Kịch bản 5: Phát hiện tệp nghi mã hóa / Ransomware qua Shannon Entropy (Luật R10)
- Kịch bản 6: Nhận diện dữ liệu cá nhân trong ảnh qua Windows Native OCR
- Kịch bản 7: Bất thường hành vi thói quen (UEBA Anomaly - Luật R11)
- Kịch bản 8: Dọn dẹp và khôi phục sandbox về ban đầu
"""
import os
import shutil
import sys
import time
import zipfile
from pathlib import Path

# Thêm đường dẫn gốc vào sys.path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

SANDBOX = ROOT / "data" / "sandbox"


def ensure_sandbox():
    SANDBOX.mkdir(parents=True, exist_ok=True)
    csv_file = SANDBOX / "khach_hang.csv"
    if not csv_file.exists():
        print("[*] Thư mục sandbox chưa có dữ liệu mẫu. Đang khởi tạo...")
        from eval.make_sample_data import main as init_data
        init_data()
    print(f"[OK] Thư mục Sandbox sẵn sàng tại: {SANDBOX}")


def print_header(title):
    print("\n" + "=" * 65)
    print(f" >>> {title.upper()} <<< ")
    print("=" * 65)


def scenario_1_archive():
    print_header("Kịch bản 1: Nén dữ liệu nhạy cảm chứa PII (Luật R04)")
    print("Mô tả: Người dùng hoặc mã độc nén tệp 'khach_hang.csv' thành tệp zip.")
    print("Cơ chế:")
    print("  - Tầng 1 (Rule): Phát hiện tạo file zip chứa nội dung PII (CCCD, SĐT, Thẻ).")
    print("  - Tầng 2 (LLM): Qwen phân tích ngữ cảnh nén và đề xuất 'quarantine' (cách ly).")
    print("  - Dashboard: Hiển thị cảnh báo và chờ người dùng DUYỆT cách ly.")
    print("-" * 65)
    
    zip_path = SANDBOX / "ho_so_nhay_cam.zip"
    src_file = SANDBOX / "khach_hang.csv"
    
    if not src_file.exists():
        print("[!] Không tìm thấy khach_hang.csv, đang tạo lại...")
        ensure_sandbox()
        
    print(f"[1] Đang nén '{src_file.name}' vào '{zip_path.name}'...")
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
        z.write(src_file, arcname="khach_hang.csv")
        
    print("[2] Đã tạo tệp zip thành công!")
    print("[>>>] HÃY QUAN SÁT Dashboard (http://127.0.0.1:8501) để thấy cảnh báo và bấm 'Duyệt cách ly'!")


def scenario_2_disguise():
    print_header("Kịch bản 2: Ngụy trang đuôi tệp nhạy cảm (Luật R06)")
    print("Mô tả: Đổi đuôi tệp 'khach_hang.csv' chứa PII thành 'khach_hang_backup.dat'.")
    print("Cơ chế:")
    print("  - Tầng 1: File Extractor nhận diện nội dung thực chất là CSV/Text chứa PII")
    print("            dù phần mở rộng đã bị đổi sang đuôi nhị phân/tạm.")
    print("  - Tầng 2: LLM đánh giá hành vi che giấu (Defense Evasion - MITRE T1036).")
    print("-" * 65)
    
    src_file = SANDBOX / "khach_hang.csv"
    target_file = SANDBOX / "khach_hang_backup.dat"
    
    if not src_file.exists():
        ensure_sandbox()
        
    print(f"[1] Đang sao chép và đổi đuôi sang '{target_file.name}'...")
    shutil.copy2(src_file, target_file)
    print("[2] Đã tạo tệp ngụy trang thành công!")
    print("[>>>] HÃY QUAN SÁT Dashboard để thấy cảnh báo R06_EXTENSION_DISGUISE!")


def scenario_3_mass_usb():
    print_header("Kịch bản 3: Sao chép dữ liệu ra USB (Luật R02 / R03)")
    print("Mô tả: Phát hiện ghi tệp chứa PII hoặc chép nhiều tệp vào thiết bị USB.")
    print("-" * 65)
    
    import psutil
    removables = []
    for part in psutil.disk_partitions(all=False):
        if "removable" in (part.opts or "").lower():
            removables.append(part.mountpoint)
            
    if removables:
        usb_dir = Path(removables[0])
        print(f"[*] Tìm thấy USB tại: {usb_dir}")
        dest = usb_dir / "khach_hang_leak.csv"
        src = SANDBOX / "khach_hang.csv"
        try:
            shutil.copy2(src, dest)
            print(f"[OK] Đã chép tệp nhạy cảm ra USB: {dest}")
        except Exception as e:
            print(f"[!] Không thể ghi ra USB: {e}")
    else:
        print("[!] Không phát hiện USB vật lý. Đang kích hoạt tạo 10 tệp liên tiếp...")
        for i in range(10):
            (SANDBOX / f"tai_lieu_nhay_cam_{i}.txt").write_text(
                f"Tài liệu mật số {i}: CCCD 001099001234, SĐT 0912345678", encoding="utf-8"
            )
            time.sleep(0.3)
        print("[OK] Đã tạo 10 tệp nhạy cảm liên tiếp. Kiểm tra Dashboard!")


def scenario_4_api_keys_and_db():
    print_header("Kịch bản 4: Rò rỉ Khóa API & Chuỗi kết nối CSDL (Tệp .env)")
    print("Mô tả: Tạo tệp cấu hình '.env' chứa OpenAI API Key và chuỗi kết nối PostgreSQL.")
    print("Cơ chế:")
    print("  - Tầng 1: Bộ nhận diện API Key & Database URI phát hiện thông tin định danh IT nhạy cảm.")
    print("  - Masking: Mật khẩu database và phần giữa API Key được tự động che giấu.")
    print("-" * 65)
    
    env_file = SANDBOX / "production.env"
    env_content = (
        "# Cấu hình hệ thống Production (Bảo mật cao)\n"
        "OPENAI_API_KEY=sk-proj-9876543210abcdef9876543210abcdef9876543210abcdef\n"
        "DATABASE_URL=postgres://db_admin:SuperSecretPassword2026!@10.0.1.50:5432/core_production\n"
        "GITHUB_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz0123456789\n"
        "AWS_KEY=AKIAIOSFODNN7EXAMPLE\n"
    )
    env_file.write_text(env_content, encoding="utf-8")
    print(f"[OK] Đã tạo tệp '{env_file.name}' trong sandbox!")
    print("[>>>] HÃY QUAN SÁT Dashboard: Cảnh báo R01 xuất hiện với các loại: api_key, db_uri!")


def scenario_5_high_entropy_ransomware():
    print_header("Kịch bản 5: Phát hiện tệp mã hóa/Ransomware qua Shannon Entropy (Luật R10)")
    print("Mô tả: Mã độc tống tiền ghi tệp mã hóa tại chỗ với độ hỗn loạn byte rất cao.")
    print("Cơ chế:")
    print("  - Tầng 1: Hàm file_entropy() đo độ hỗn loạn (Entropy > 7.6/8.0).")
    print("  - Kích hoạt luật R10_HIGH_ENTROPY_ENCRYPTED cảnh báo nguy cơ Ransomware mà không cần đổi đuôi.")
    print("-" * 65)
    
    enc_file = SANDBOX / "tai_lieu_quan_trong.dat"
    random_bytes = os.urandom(32768)  # 32KB dữ liệu ngẫu nhiên có entropy ~ 7.99
    enc_file.write_bytes(random_bytes)
    
    from agent.file_extractor import calculate_entropy
    ent = calculate_entropy(random_bytes)
    print(f"[OK] Đã tạo tệp '{enc_file.name}' với Shannon Entropy đo được: {ent:.2f} / 8.0")
    print("[>>>] HÃY QUAN SÁT Dashboard: Cảnh báo R10_HIGH_ENTROPY_ENCRYPTED xuất hiện!")


def scenario_6_image_ocr():
    print_header("Kịch bản 6: Nhận diện dữ liệu cá nhân trong ảnh qua Windows Native OCR")
    print("Mô tả: Người dùng lưu ảnh chụp tài liệu chứa số CCCD.")
    print("Cơ chế:")
    print("  - Cảm biến phát hiện tệp ảnh (.png/.jpg).")
    print("  - Gọi trực tiếp Windows Native OCR Engine (Windows Runtime API) trích xuất chữ.")
    print("  - Bộ detectors.py quét thấy số CCCD và gắn cảnh báo nhạy cảm.")
    print("-" * 65)
    
    # Tạo ảnh mẫu bằng PowerShell System.Drawing
    img_path = SANDBOX / "anh_chup_cccd.png"
    ps_cmd = (
        f"Add-Type -AssemblyName System.Drawing; "
        f"$bmp = New-Object System.Drawing.Bitmap 450, 120; "
        f"$g = [System.Drawing.Graphics]::FromImage($bmp); "
        f"$g.Clear([System.Drawing.Color]::White); "
        f"$font = New-Object System.Drawing.Font 'Arial', 18; "
        f"$brush = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::Black); "
        f"$g.DrawString('CCCD: 001203456789', $font, $brush, 20, 40); "
        f"$bmp.Save('{str(img_path)}', [System.Drawing.Imaging.ImageFormat]::Png); "
        f"$g.Dispose(); $bmp.Dispose();"
    )
    os.system(f'powershell -Command "{ps_cmd}"')
    
    print(f"[OK] Đã tạo ảnh chụp mẫu tại: {img_path.name}")
    print("[*] Đang thử trích xuất bằng bộ Windows Native OCR...")
    from agent.file_extractor import read_text
    extracted = read_text(img_path)
    print(f"    -> Văn bản OCR trích xuất được: '{extracted}'")
    from agent.detectors import scan_text
    p = scan_text(extracted)
    print(f"    -> Dữ liệu nhạy cảm phát hiện: {p['counts']}")
    print("[>>>] HÃY QUAN SÁT Dashboard để thấy cảnh báo từ tệp ảnh!")


def scenario_7_ueba_anomaly():
    print_header("Kịch bản 7: Bất thường thói quen người dùng (UEBA Anomaly - Luật R11)")
    print("Mô tả: Đột biến hành vi truy cập nhiều tệp nhạy cảm liên tiếp trong thời gian ngắn.")
    print("Cơ chế:")
    print("  - Tầng UEBA: Mô hình Unsupervised Isolation Forest phân tích vector đặc trưng 6 chiều.")
    print("  - Tính toán Anomaly Score dựa trên độ lệch so với thói quen nền (Baseline profile).")
    print("  - Kích hoạt luật R11_UEBA_ANOMALY kèm danh sách các yếu tố giải thích (XAI).")
    print("-" * 65)
    
    from agent.ueba import UEBAEngine
    ueba = UEBAEngine(ROOT / "data" / "ueba_model.joblib")
    
    print("[*] Đang mô phỏng chuỗi 15 thao tác tệp nhạy cảm liên tiếp...")
    now = time.time()
    score, is_anom, factors = 0, False, []
    for i in range(15):
        p = SANDBOX / f"ho_so_nhan_su_{i}.docx"
        p.write_text(f"Hồ sơ {i}: CCCD 001099123456, Lương thực nhận 30.000.000", encoding="utf-8")
        score, is_anom, factors = ueba.evaluate_event({
            "ts": now + i * 0.4,
            "path": str(p),
            "sensitivity": 70,
            "entropy": 4.5
        })
        time.sleep(0.1)
        
    print(f"[OK] Đã hoàn tất chuỗi thao tác!")
    print(f"    -> Điểm bất thường UEBA (Anomaly Score): {score}/100")
    print(f"    -> Đánh giá bất thường: {is_anom}")
    print(f"    -> Các yếu tố cảnh báo giải thích được (XAI): {factors}")
    print("[>>>] HÃY QUAN SÁT Dashboard để thấy cảnh báo R11_UEBA_ANOMALY!")


def scenario_cleanup():
    print_header("Dọn dẹp Thư mục Thử nghiệm (Sandbox Reset)")
    confirm = input("Bạn có chắc muốn xóa các tệp tạo thêm và tạo lại sandbox gốc? (y/n): ")
    if confirm.lower() == "y":
        if SANDBOX.exists():
            shutil.rmtree(SANDBOX)
        from eval.make_sample_data import main as init_data
        init_data()
        print("[OK] Sandbox đã được khôi phục về trạng thái sạch ban đầu!")


def main_menu():
    ensure_sandbox()
    while True:
        print("\n" + "=" * 55)
        print("   HỆ THỐNG DEMO DLP AGENT TRÌNH DIỄN HỘI ĐỒNG (V2)")
        print("=" * 55)
        print("1. Kịch bản 1: Nén tệp nhạy cảm (Luật R04)")
        print("2. Kịch bản 2: Đổi đuôi tệp ngụy trang (Luật R06)")
        print("3. Kịch bản 3: Chép tệp ra USB / Hàng loạt (Luật R02/R03)")
        print("4. Kịch bản 4: Rò rỉ Khóa API & Database URI (Tệp .env)")
        print("5. Kịch bản 5: Tệp mã hóa ngẫu nhiên / Ransomware (Luật R10)")
        print("6. Kịch bản 6: Nhận diện dữ liệu trong ảnh (Windows OCR)")
        print("7. Kịch bản 7: Bất thường hành vi thói quen (UEBA Anomaly - Luật R11)")
        print("8. Dọn dẹp & Reset thư mục Sandbox")
        print("0. Thoát")
        print("-" * 55)
        
        choice = input("Chọn kịch bản demo (0-8): ").strip()
        if choice == "1":
            scenario_1_archive()
        elif choice == "2":
            scenario_2_disguise()
        elif choice == "3":
            scenario_3_mass_usb()
        elif choice == "4":
            scenario_4_api_keys_and_db()
        elif choice == "5":
            scenario_5_high_entropy_ransomware()
        elif choice == "6":
            scenario_6_image_ocr()
        elif choice == "7":
            scenario_7_ueba_anomaly()
        elif choice == "8":
            scenario_cleanup()
        elif choice == "0":
            print("Tạm biệt!")
            break
        else:
            print("[!] Lựa chọn không hợp lệ, vui lòng chọn lại.")
            

if __name__ == "__main__":
    main_menu()
