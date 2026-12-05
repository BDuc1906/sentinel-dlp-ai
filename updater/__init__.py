"""updater: Hệ thống tự động kiểm tra phiên bản, xác thực SHA-256, sao lưu & Rollback cho Sentinel DLP AI."""
from .integrity_checker import (
    compute_file_sha256,
    parse_sha256_text,
    verify_authenticode_signature,
    verify_file_sha256,
)
from .update_service import UpdateService, create_pre_update_backup, rollback_from_backup
from .version_checker import (
    GitHubReleaseChecker,
    UpdateInfo,
    check_db_compatibility,
    classify_update,
    get_local_db_schema_version,
    is_newer_version,
    parse_semver,
)

__all__ = [
    "GitHubReleaseChecker",
    "UpdateInfo",
    "UpdateService",
    "check_db_compatibility",
    "classify_update",
    "compute_file_sha256",
    "create_pre_update_backup",
    "get_local_db_schema_version",
    "is_newer_version",
    "parse_semver",
    "parse_sha256_text",
    "rollback_from_backup",
    "verify_authenticode_signature",
    "verify_file_sha256",
]
