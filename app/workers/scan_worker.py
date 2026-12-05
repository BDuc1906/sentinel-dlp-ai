"""ScanWorker: Quét thư mục tìm kiếm dữ liệu nhạy cảm ở luồng nền (QThread) không gây đơ giao diện."""
import os
from pathlib import Path
from typing import List, Optional

from PySide6.QtCore import QThread, Signal

from agent.detectors import mask, scan_text, sensitivity
from agent.file_extractor import SCAN_EXT, extract_text
from shared.paths import is_subpath


class ScanWorker(QThread):
    progress = Signal(int, int, str)       # current, total, current_path
    finding = Signal(dict)                 # finding_dict
    scan_finished = Signal(int, int)       # total_scanned, total_findings
    error = Signal(str)

    def __init__(
        self,
        target_dirs: List[str],
        max_file_mb: int = 20,
        exclude_dirs: Optional[List[str]] = None,
    ):
        super().__init__()
        self.target_dirs = target_dirs
        self.max_file_mb = max_file_mb
        self.exclude_dirs = [str(Path(d).resolve()) for d in (exclude_dirs or []) if d]
        self._is_cancelled = False

    def cancel(self):
        self._is_cancelled = True

    def _is_excluded(self, p: str | Path) -> bool:
        return any(is_subpath(p, ex) for ex in self.exclude_dirs)

    def run(self):
        try:
            # 1. Thu thập danh sách các tệp cần quét
            files_to_scan = []
            valid_exts = SCAN_EXT

            for d in self.target_dirs:
                p = Path(d)
                if not p.exists() or not p.is_dir() or self._is_excluded(p):
                    continue
                for root, dirs, files in os.walk(str(p)):
                    if self._is_cancelled:
                        return
                    dirs[:] = [sub for sub in dirs if not self._is_excluded(Path(root) / sub)]
                    for f in files:
                        ext = os.path.splitext(f)[1].lower()
                        if ext in valid_exts:
                            fp = Path(root) / f
                            if self._is_excluded(fp):
                                continue
                            files_to_scan.append(str(fp))

            total_files = len(files_to_scan)
            findings_count = 0

            # 2. Quét từng tệp
            for i, fpath in enumerate(files_to_scan):
                if self._is_cancelled:
                    break
                self.progress.emit(i + 1, total_files, fpath)

                try:
                    ext_res = extract_text(fpath, max_mb=self.max_file_mb)
                    if not ext_res.text:
                        continue

                    # Phát hiện nhạy cảm trong văn bản
                    res = scan_text(ext_res.text)
                    aggregated_pii = res.get("counts", {})
                    aggregated_samples = res.get("samples", {})
                    sens = res.get("sensitivity", 0)

                    if sens > 0:
                        findings_count += 1
                        self.finding.emit({
                            "path": fpath,
                            "filename": Path(fpath).name,
                            "ext": Path(fpath).suffix.lower(),
                            "sensitivity": sens,
                            "sensitivity_level": res.get("sensitivity_level", "low"),
                            "pii": aggregated_pii,
                            "samples": aggregated_samples,
                        })
                except Exception:
                    continue

            self.scan_finished.emit(total_files, findings_count)
        except Exception as e:
            self.error.emit(str(e))
