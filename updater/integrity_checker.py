"""updater.integrity_checker: Xác thực tính toàn vẹn SHA-256 và chữ ký số Authenticode trên Windows."""
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Optional, Tuple

_SHA256_RE = re.compile(r"\b([a-fA-F0-9]{64})\b")


def compute_file_sha256(file_path: Path) -> str:
    """Tính mã băm SHA-256 của tệp tin theo từng khối 64KB."""
    hasher = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest().lower()


def parse_sha256_text(text: str, target_filename: Optional[str] = None) -> Optional[str]:
    """Trích xuất chuỗi SHA-256 (64 ký tự hex) từ nội dung tệp .sha256 hoặc mô tả phát hành."""
    if not text:
        return None
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if target_filename:
        target_lower = target_filename.lower()
        for ln in lines:
            if target_lower in ln.lower():
                m = _SHA256_RE.search(ln)
                if m:
                    return m.group(1).lower()
    # Dự phòng: tìm chuỗi 64 hex hợp lệ đầu tiên
    for ln in lines:
        m = _SHA256_RE.search(ln)
        if m:
            return m.group(1).lower()
    return None


def verify_file_sha256(file_path: Path, expected_sha256: str) -> Tuple[bool, str]:
    """Kiểm tra tệp tải về có khớp chính xác mã SHA-256 công bố hay không."""
    if not file_path.exists() or not file_path.is_file():
        return False, f"Không tìm thấy tệp cập nhật: {file_path}"

    expected = (expected_sha256 or "").strip().lower()
    if not _SHA256_RE.fullmatch(expected):
        return False, "Mã SHA-256 công bố không hợp lệ hoặc bị thiếu (không cho phép cài đặt chưa xác thực)."

    actual = compute_file_sha256(file_path)
    if actual != expected:
        return False, f"Cảnh báo sai lệch SHA-256!\nKỳ vọng: {expected}\nThực tế: {actual}"

    return True, f"SHA-256 hợp lệ ({actual[:16]}...)"


def verify_authenticode_signature(
    file_path: Path,
    expected_signer: Optional[str] = None,
    require_valid_signature: bool = False,
) -> Tuple[bool, str]:
    """Kiểm tra chữ ký số Authenticode trên Windows để xác thực danh tính nhà phát hành tệp .exe."""
    if not file_path.exists() or not file_path.is_file():
        return False, f"Không tìm thấy tệp để kiểm tra chữ ký: {file_path}"

    if sys.platform != "win32":
        if require_valid_signature:
            return False, "Không thể xác minh Authenticode ngoài môi trường Windows."
        return True, "Bỏ qua Authenticode ngoài Windows (chỉ kiểm tra SHA-256)"

    try:
        ps_cmd = (
            "$sig = Get-AuthenticodeSignature -LiteralPath $env:SENTINEL_AUTH_TARGET; "
            "$subj = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { '' }; "
            "[PSCustomObject]@{ Status = $sig.Status.ToString(); Subject = $subj; Message = $sig.StatusMessage } | ConvertTo-Json -Compress"
        )
        env = os.environ.copy()
        env["SENTINEL_AUTH_TARGET"] = str(file_path)
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=10,
            env=env,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if res.returncode != 0 or not res.stdout.strip():
            if require_valid_signature:
                return False, "Không thể truy vấn chữ ký số Authenticode."
            return True, "Không thể kiểm tra Authenticode (đã xác thực SHA-256)"

        info = json.loads(res.stdout.strip())
        status = str(info.get("Status") or "UnknownError")
        subject = str(info.get("Subject") or "")

        if status == "Valid":
            if expected_signer and expected_signer.lower() not in subject.lower():
                return False, f"Chữ ký số không khớp nhà phát hành yêu cầu: {subject}"
            return True, f"Authenticode hợp lệ ({subject})"

        # Chữ ký đã bị sửa đổi, thu hồi hoặc không tin cậy: luôn từ chối kể cả khi không bật strict
        if status != "NotSigned" and (status in ("HashMismatch", "NotTrusted", "Revoked") or subject):
            return False, f"Chữ ký số Authenticode không hợp lệ ({status})"

        if require_valid_signature:
            return False, f"Từ chối gói cập nhật chưa có chữ ký số hợp lệ (Trạng thái: {status})"

        return True, f"Gói chưa ký số thương mại ({status}) — đã xác thực SHA-256"
    except Exception as e:
        if require_valid_signature:
            return False, f"Lỗi kiểm tra chữ ký số Authenticode: {e}"
        return True, f"Không thể kiểm tra Authenticode ({e})"
