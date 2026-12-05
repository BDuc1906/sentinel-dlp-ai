"""updater.update_service: Tải bản cập nhật, xác thực SHA-256, sao lưu dữ liệu và thực thi cài đặt kèm Rollback."""
import json
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Callable, Optional, Tuple
import urllib.request

from shared.paths import ensure_user_config, get_app_dir, get_data_dir, is_frozen
from shared.version import APP_VERSION
from .integrity_checker import parse_sha256_text, verify_authenticode_signature, verify_file_sha256
from .version_checker import GitHubReleaseChecker, UpdateInfo, check_db_compatibility


def create_pre_update_backup(cfg: Optional[dict] = None, current_version: str = APP_VERSION) -> Path:
    """Tạo bản sao lưu nguyên vẹn cho SQLite Database (WAL-safe) và config.json trước khi cập nhật."""
    from agent.config import load_config

    if cfg is None:
        cfg = load_config(ensure_user_config())

    ts = time.strftime("%Y%m%d_%H%M%S")
    backup_dir = get_data_dir() / "data" / "backups" / f"v{current_version}_{ts}"
    backup_dir.mkdir(parents=True, exist_ok=True)

    # 1. Sao lưu SQLite DB an toàn bằng sqlite3 backup API (xử lý trọn vẹn WAL)
    db_path = Path(cfg.get("db_path", get_data_dir() / "data" / "agent.db"))
    if db_path.exists():
        dst_db = backup_dir / "agent.db"
        src_conn = sqlite3.connect(str(db_path), timeout=5.0)
        dst_conn = sqlite3.connect(str(dst_db))
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
            src_conn.close()

    # 2. Sao lưu tệp cấu hình người dùng
    cfg_path = Path(cfg.get("_path") or ensure_user_config())
    if cfg_path.exists():
        shutil.copy2(cfg_path, backup_dir / "config.json")

    manifest = {
        "version": current_version,
        "timestamp": ts,
        "db_path": str(db_path),
        "config_path": str(cfg_path),
        "note": "Quarantine vault, logs và UEBA model được bảo toàn độc lập tại DATA_DIR.",
    }
    (backup_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    return backup_dir


def rollback_from_backup(backup_dir: Path) -> Tuple[bool, str]:
    """Khôi phục SQLite Database và cấu hình từ bản snapshot trước nâng cấp nếu xảy ra lỗi."""
    backup_dir = Path(backup_dir)
    manifest_file = backup_dir / "manifest.json"
    if not manifest_file.exists():
        return False, f"Không tìm thấy manifest sao lưu tại {backup_dir}"

    try:
        manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
        db_target = Path(manifest["db_path"])
        cfg_target = Path(manifest["config_path"])

        bak_db = backup_dir / "agent.db"
        if bak_db.exists():
            db_target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(bak_db, db_target)
            # Xóa WAL/SHM cũ có thể xung đột với bản snapshot
            for suffix in ("-wal", "-shm"):
                wal_f = Path(str(db_target) + suffix)
                if wal_f.exists():
                    try:
                        wal_f.unlink()
                    except Exception:
                        pass

        bak_cfg = backup_dir / "config.json"
        if bak_cfg.exists():
            cfg_target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(bak_cfg, cfg_target)

        return True, f"Đã khôi phục (Rollback) dữ liệu về phiên bản {manifest.get('version')}"
    except Exception as e:
        return False, f"Lỗi khi khôi phục sao lưu: {e}"


class UpdateService:
    """Điều phối quy trình kiểm tra, tải xuống, xác thực SHA-256, sao lưu và cập nhật."""

    def __init__(self, repo: Optional[str] = None):
        self.checker = GitHubReleaseChecker(repo=repo) if repo else GitHubReleaseChecker()

    def check_for_updates(
        self,
        current_version: str = APP_VERSION,
        api_url: Optional[str] = None,
        db_path: Optional[Path] = None,
    ) -> UpdateInfo:
        return self.checker.check_latest(current_version=current_version, api_url=api_url, db_path=db_path)

    def fetch_expected_sha256(self, info: UpdateInfo) -> str:
        """Lấy mã SHA-256 kỳ vọng từ field sẵn có hoặc tải từ tệp `.sha256` đi kèm Release."""
        if info.expected_sha256:
            return info.expected_sha256
        if not info.sha256_url:
            return ""
        req = urllib.request.Request(
            info.sha256_url,
            headers={"User-Agent": f"Sentinel-DLP-AI/{APP_VERSION}"},
        )
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            content = resp.read().decode("utf-8", errors="replace")
            return parse_sha256_text(content, target_filename=info.asset_name) or ""

    def download_and_verify(
        self,
        info: UpdateInfo,
        progress_cb: Optional[Callable[[int, str], None]] = None,
        require_authenticode: bool = False,
        expected_signer: Optional[str] = None,
        db_path: Optional[Path] = None,
    ) -> Tuple[Path, str]:
        """Tải tệp cài đặt, kiểm tra tương thích DB, xác thực SHA-256 & Authenticode. Trả về `(setup_path, verify_msg)`."""
        if not info.download_url:
            raise ValueError("Bản phát hành không chứa tệp cài đặt Windows (.exe) hợp lệ.")

        if not info.db_compatible:
            raise ValueError(info.extra.get("db_compat_msg") or "Lược đồ cơ sở dữ liệu không tương thích để nâng cấp tự động.")

        db_ok, db_msg = check_db_compatibility(
            info.update_type,
            target_schema_ver=info.extra.get("db_schema_version"),
            min_supported_schema=info.extra.get("min_db_schema_version"),
            max_supported_schema=info.extra.get("max_db_schema_version"),
            db_breaking=bool(info.extra.get("db_breaking")),
            db_path=db_path,
        )
        if not db_ok:
            raise ValueError(db_msg)

        def _notify(pct: int, msg: str):
            if progress_cb:
                progress_cb(pct, msg)

        updates_dir = get_data_dir() / "data" / "updates"
        updates_dir.mkdir(parents=True, exist_ok=True)
        dest_exe = updates_dir / (info.asset_name or "Sentinel-DLP-AI-Setup.exe")

        _notify(5, f"Đang kiểm tra chữ ký SHA-256 công bố ({db_msg})...")
        expected_sha = self.fetch_expected_sha256(info)
        if not expected_sha:
            raise ValueError(
                "Thiếu mã băm xác thực SHA-256 từ bản phát hành. Từ chối tự động cài đặt để đảm bảo an toàn."
            )

        _notify(10, f"Đang tải xuống {dest_exe.name}...")
        req = urllib.request.Request(
            info.download_url,
            headers={"User-Agent": f"Sentinel-DLP-AI/{APP_VERSION}"},
        )
        with urllib.request.urlopen(req, timeout=60.0) as resp:
            total = int(resp.headers.get("Content-Length") or info.asset_size_bytes or 0)
            downloaded = 0
            chunk_size = 65536
            with open(dest_exe, "wb") as f:
                while True:
                    chunk = resp.read(chunk_size)
                    if not chunk:
                        break
                    f.write(chunk)
                    downloaded += len(chunk)
                    if total > 0:
                        pct = 10 + int((downloaded / total) * 70)
                        mb_done = downloaded / (1024 * 1024)
                        mb_tot = total / (1024 * 1024)
                        _notify(min(80, pct), f"Đang tải xuống: {mb_done:.1f} / {mb_tot:.1f} MB")

        _notify(85, "Đang kiểm tra tính toàn vẹn SHA-256...")
        ok, sha_msg = verify_file_sha256(dest_exe, expected_sha)
        if not ok:
            try:
                dest_exe.unlink()
            except Exception:
                pass
            raise ValueError(sha_msg)

        _notify(93, "Đang kiểm tra chữ ký số Authenticode...")
        sig_ok, sig_msg = verify_authenticode_signature(
            dest_exe,
            expected_signer=expected_signer,
            require_valid_signature=require_authenticode,
        )
        if not sig_ok:
            try:
                dest_exe.unlink()
            except Exception:
                pass
            raise ValueError(sig_msg)

        combined_msg = f"{sha_msg} | {sig_msg}"
        _notify(100, combined_msg)
        return dest_exe, combined_msg

    @staticmethod
    def build_updater_script(
        setup_exe: Path,
        backup_dir: Path,
        relaunch_exe: Optional[Path] = None,
        updater_log: Optional[Path] = None,
    ) -> Path:
        """Tạo script PowerShell độc lập trong %TEMP% để đóng app, chạy Inno Setup và Rollback nếu lỗi."""
        log_path = updater_log or (get_data_dir() / "data" / "updater.log")
        log_path.parent.mkdir(parents=True, exist_ok=True)
        script_path = Path(tempfile.gettempdir()) / "sentinel_apply_update.ps1"

        relaunch_block = ""
        if relaunch_exe and relaunch_exe.exists():
            relaunch_block = f'Start-Process -FilePath "{relaunch_exe}" -ArgumentList "--post-update"'

        ps_code = f"""# Sentinel DLP AI External Updater & Rollback Guard
$ErrorActionPreference = "Continue"
$LogFile = "{log_path}"
function Write-UpdLog([string]$msg) {{
    Add-Content -Path $LogFile -Value ("$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') " + $msg)
}}

Write-UpdLog "Bat dau quy trinh cap nhat tu {setup_exe}"
Start-Sleep -Seconds 2

$BackupDir = "{backup_dir}"
$ManifestPath = Join-Path $BackupDir "manifest.json"
$Manifest = $null
if (Test-Path $ManifestPath) {{
    try {{
        $Manifest = Get-Content -Raw -Path $ManifestPath -Encoding UTF8 | ConvertFrom-Json
    }} catch {{
        Write-UpdLog "Canh bao: Khong the doc manifest.json: $_"
    }}
}}

# 1. Gui tin hieu dung an toan cho Security Agent truoc de kip ghi xong SQLite/Quarantine
if ($Manifest -and $Manifest.db_path) {{
    $DataRoot = Split-Path -Parent $Manifest.db_path
}} else {{
    $DataRoot = Split-Path -Parent (Split-Path -Parent $BackupDir)
}}
$StopSignal = Join-Path $DataRoot "agent.stop"
New-Item -ItemType Directory -Path $DataRoot -Force | Out-Null
Set-Content -Path $StopSignal -Value "update" -Encoding UTF8
for ($i = 0; $i -lt 20; $i++) {{
    if (-not (Get-Process -Name "SentinelAgent" -ErrorAction SilentlyContinue)) {{ break }}
    Start-Sleep -Milliseconds 500
}}

# 2. Dong Desktop UI nhe nhang truoc khi fallback force
Get-Process -Name "SentinelDLP" -ErrorAction SilentlyContinue | ForEach-Object {{ $_.CloseMainWindow() | Out-Null }}
Start-Sleep -Seconds 1
if (Get-Process -Name "SentinelAgent" -ErrorAction SilentlyContinue) {{
    Write-UpdLog "SentinelAgent khong tu thoat sau 10s, buoc dung fallback."
    Stop-Process -Name "SentinelAgent" -Force -ErrorAction SilentlyContinue
}}
Stop-Process -Name "SentinelDLP" -Force -ErrorAction SilentlyContinue
Remove-Item -Path $StopSignal -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 1

# 3. Chay bo cai Inno Setup o che do Silent
$proc = Start-Process -FilePath "{setup_exe}" -ArgumentList "/SILENT","/NORESTART","/CLOSEAPPLICATIONS" -Wait -PassThru
if ($proc.ExitCode -eq 0) {{
    Write-UpdLog "Cai dat phien ban moi thanh cong (ExitCode=0)."
    {relaunch_block}
}} else {{
    Write-UpdLog "LOI CAI DAT (ExitCode=$($proc.ExitCode)). Dang thuc hien Rollback du lieu..."
    $bakDb = Join-Path $BackupDir "agent.db"
    $bakCfg = Join-Path $BackupDir "config.json"
    $dbTarget = if ($Manifest -and $Manifest.db_path) {{ $Manifest.db_path }} else {{ Join-Path $DataRoot "agent.db" }}
    $cfgTarget = if ($Manifest -and $Manifest.config_path) {{ $Manifest.config_path }} else {{ Join-Path (Split-Path -Parent $DataRoot) "config.json" }}

    if (Test-Path $bakDb) {{
        Copy-Item -Path $bakDb -Destination $dbTarget -Force
        foreach ($sfx in @("-wal", "-shm", "-journal")) {{
            $walFile = "$dbTarget$sfx"
            if (Test-Path $walFile) {{
                Remove-Item -Path $walFile -Force -ErrorAction SilentlyContinue
            }}
        }}
    }}
    if (Test-Path $bakCfg) {{
        Copy-Item -Path $bakCfg -Destination $cfgTarget -Force
    }}
    Write-UpdLog "Da hoan tat Rollback snapshot (bao gom don -wal/-shm) tu $BackupDir."
    {relaunch_block}
}}
"""
        script_path.write_text(ps_code, encoding="utf-8-sig")
        return script_path

    @classmethod
    def launch_external_updater(cls, setup_exe: Path, backup_dir: Path) -> Path:
        """Khởi chạy tiến trình updater độc lập bên ngoài thư mục cài đặt."""
        relaunch_exe = (get_app_dir() / "SentinelDLP.exe") if is_frozen() else None
        script_path = cls.build_updater_script(
            setup_exe=setup_exe,
            backup_dir=backup_dir,
            relaunch_exe=relaunch_exe,
        )
        creation_flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
        subprocess.Popen(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creation_flags,
        )
        return script_path
