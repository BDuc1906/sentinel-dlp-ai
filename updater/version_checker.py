"""updater.version_checker: Kiểm tra phiên bản mới từ GitHub Releases và phân loại Patch/Minor/Major."""
from dataclasses import dataclass, field
import json
from pathlib import Path
import re
import sqlite3
from typing import Optional, Tuple
import urllib.error
import urllib.request

from shared.version import (
    APP_VERSION,
    DB_SCHEMA_VERSION,
    DEFAULT_SETUP_ASSET_NAME,
    DEFAULT_SHA256_ASSET_NAME,
    DEFAULT_UPDATE_REPO,
)
from .integrity_checker import parse_sha256_text

_SEMVER_RE = re.compile(r"^[vV]?(\d+)\.(\d+)\.(\d+)")


@dataclass
class UpdateInfo:
    available: bool
    current_version: str = APP_VERSION
    latest_version: str = APP_VERSION
    update_type: str = "none"  # "patch" | "minor" | "major" | "none"
    release_name: str = ""
    changelog: str = ""
    download_url: str = ""
    sha256_url: str = ""
    expected_sha256: str = ""
    asset_name: str = ""
    asset_size_bytes: int = 0
    html_url: str = ""
    db_compatible: bool = True
    error: str = ""
    extra: dict = field(default_factory=dict)


def parse_semver(ver_str: str) -> Tuple[int, int, int]:
    """Phân tích chuỗi phiên bản dạng v2.2.0 thành tuple (major, minor, patch)."""
    m = _SEMVER_RE.match((ver_str or "").strip())
    if not m:
        return (0, 0, 0)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def is_newer_version(current_ver: str, candidate_ver: str) -> bool:
    """So sánh hai phiên bản SemVer."""
    return parse_semver(candidate_ver) > parse_semver(current_ver)


def classify_update(current_ver: str, candidate_ver: str) -> str:
    """Phân loại mức độ cập nhật: major / minor / patch / none."""
    cur = parse_semver(current_ver)
    cand = parse_semver(candidate_ver)
    if cand <= cur:
        return "none"
    if cand[0] > cur[0]:
        return "major"
    if cand[1] > cur[1]:
        return "minor"
    return "patch"


def get_local_db_schema_version(db_path: Optional[Path] = None) -> int:
    """Đọc `PRAGMA user_version` trực tiếp từ SQLite DB cục bộ (mặc định DB_SCHEMA_VERSION nếu chưa tạo)."""
    if db_path is not None:
        p = Path(db_path)
        if p.exists() and p.is_file():
            try:
                conn = sqlite3.connect(str(p), timeout=2.0)
                try:
                    row = conn.execute("PRAGMA user_version;").fetchone()
                    if row is not None and int(row[0]) > 0:
                        return int(row[0])
                finally:
                    conn.close()
            except sqlite3.Error:
                pass
    return DB_SCHEMA_VERSION


def _parse_int_tag(text: str, pattern: str) -> Optional[int]:
    m = re.search(pattern, text or "", flags=re.IGNORECASE)
    if not m:
        return None
    try:
        return int(m.group(1))
    except (TypeError, ValueError):
        return None


def check_db_compatibility(
    update_type: str,
    target_schema_ver: Optional[int] = None,
    current_schema_ver: Optional[int] = None,
    min_supported_schema: Optional[int] = None,
    max_supported_schema: Optional[int] = None,
    db_breaking: bool = False,
    db_path: Optional[Path] = None,
) -> Tuple[bool, str]:
    """Kiểm tra tương thích lược đồ Database trước khi cho phép tải và cài đặt bản cập nhật."""
    local_ver = (
        int(current_schema_ver)
        if current_schema_ver is not None
        else get_local_db_schema_version(db_path)
    )

    if db_breaking:
        return (
            False,
            f"Từ chối cập nhật tự động: bản phát hành thay đổi cấu trúc DB không tương thích ngược (DB cục bộ v{local_ver}).",
        )

    if max_supported_schema is not None and local_ver > int(max_supported_schema):
        return (
            False,
            f"Từ chối hạ cấp: DB cục bộ (v{local_ver}) mới hơn giới hạn hỗ trợ tối đa (v{max_supported_schema}) của bản phát hành.",
        )

    if target_schema_ver is not None and max_supported_schema is None and local_ver > int(target_schema_ver):
        return (
            False,
            f"Từ chối hạ cấp lược đồ DB (cục bộ v{local_ver} > bản phát hành v{target_schema_ver}).",
        )

    if min_supported_schema is not None and local_ver < int(min_supported_schema):
        return (
            False,
            f"Cơ sở dữ liệu cục bộ (v{local_ver}) cũ hơn mức tối thiểu yêu cầu (v{min_supported_schema}). Vui lòng nâng cấp qua bản trung gian.",
        )

    if target_schema_ver is not None and int(target_schema_ver) > local_ver:
        return (
            True,
            f"Nâng cấp lược đồ DB tương thích (v{local_ver} -> v{target_schema_ver}). Hệ thống sẽ tự động sao lưu trước khi cài.",
        )

    if update_type == "major":
        return (
            True,
            f"Bản nâng cấp Major (schema v{local_ver}): SQLite DB, cấu hình và vùng cách ly sẽ được sao lưu trước khi nâng cấp.",
        )
    return True, f"Tương thích hoàn toàn với lược đồ cơ sở dữ liệu hiện tại (v{local_ver})."


def parse_github_release_payload(
    payload: dict,
    current_version: str = APP_VERSION,
    db_path: Optional[Path] = None,
) -> UpdateInfo:
    """Chuyển đổi phản hồi JSON từ GitHub Releases API thành UpdateInfo."""
    tag = str(payload.get("tag_name") or "").strip()
    latest_ver = tag.lstrip("vV") or current_version
    release_name = str(payload.get("name") or f"Sentinel DLP AI {latest_ver}").strip()
    body = str(payload.get("body") or "").strip()
    html_url = str(payload.get("html_url") or "")

    assets = payload.get("assets") or []
    setup_url = ""
    setup_name = ""
    setup_size = 0
    sha_url = ""

    for asset in assets:
        name = str(asset.get("name") or "")
        url = str(asset.get("browser_download_url") or "")
        if name.lower().endswith(".exe") and ("sentinel" in name.lower() or "setup" in name.lower()):
            setup_url = url
            setup_name = name
            setup_size = int(asset.get("size") or 0)
        elif name.lower().endswith(".sha256"):
            sha_url = url

    # Hỗ trợ trường hợp nhúng trực tiếp SHA-256 và thông tin lược đồ DB trong Release Notes / Payload
    expected_sha = parse_sha256_text(body, target_filename=setup_name or DEFAULT_SETUP_ASSET_NAME) or ""

    target_schema = payload.get("db_schema_version")
    if target_schema is None:
        target_schema = _parse_int_tag(body, r"\bDB[-_ ]Schema\s*[:=]\s*(\d+)\b")
    min_schema = payload.get("min_db_schema_version")
    if min_schema is None:
        min_schema = _parse_int_tag(body, r"\bMin[-_ ]DB[-_ ]Schema\s*[:=]\s*(\d+)\b")
    max_schema = payload.get("max_db_schema_version")
    if max_schema is None:
        max_schema = _parse_int_tag(body, r"\bMax[-_ ]DB[-_ ]Schema\s*[:=]\s*(\d+)\b")
    db_breaking = bool(payload.get("db_breaking")) or bool(
        re.search(r"\bDB[-_ ]Breaking\s*[:=]\s*true\b", body, flags=re.IGNORECASE)
    )

    newer = is_newer_version(current_version, latest_ver)
    up_type = classify_update(current_version, latest_ver)
    compat_ok, compat_msg = check_db_compatibility(
        up_type,
        target_schema_ver=target_schema,
        min_supported_schema=min_schema,
        max_supported_schema=max_schema,
        db_breaking=db_breaking,
        db_path=db_path,
    )

    extra = {
        "db_schema_version": target_schema,
        "min_db_schema_version": min_schema,
        "max_db_schema_version": max_schema,
        "db_breaking": db_breaking,
        "db_compat_msg": compat_msg,
    }

    return UpdateInfo(
        available=newer,
        current_version=current_version,
        latest_version=latest_ver,
        update_type=up_type,
        release_name=release_name,
        changelog=body or "Không có ghi chú phát hành chi tiết.",
        download_url=setup_url,
        sha256_url=sha_url,
        expected_sha256=expected_sha,
        asset_name=setup_name or DEFAULT_SETUP_ASSET_NAME,
        asset_size_bytes=setup_size,
        html_url=html_url,
        db_compatible=compat_ok,
        extra=extra,
    )


class GitHubReleaseChecker:
    """Kiểm tra bản phát hành mới nhất từ GitHub Releases API."""

    def __init__(self, repo: str = DEFAULT_UPDATE_REPO, timeout_sec: float = 5.0):
        self.repo = (repo or DEFAULT_UPDATE_REPO).strip().strip("/")
        self.timeout_sec = timeout_sec

    def check_latest(
        self,
        current_version: str = APP_VERSION,
        api_url: Optional[str] = None,
        db_path: Optional[Path] = None,
    ) -> UpdateInfo:
        url = api_url or f"https://api.github.com/repos/{self.repo}/releases/latest"
        try:
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": f"Sentinel-DLP-AI/{current_version}",
                    "Accept": "application/vnd.github+json",
                },
            )
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return parse_github_release_payload(data, current_version=current_version, db_path=db_path)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return UpdateInfo(
                    available=False,
                    current_version=current_version,
                    error="Chưa có bản phát hành (Release) nào trên kho lưu trữ đã cấu hình.",
                )
            return UpdateInfo(
                available=False,
                current_version=current_version,
                error=f"Lỗi kết nối máy chủ phát hành (HTTP {e.code}).",
            )
        except Exception as e:
            return UpdateInfo(
                available=False,
                current_version=current_version,
                error=f"Không thể kiểm tra cập nhật (kiểm tra mạng Internet): {e}",
            )
