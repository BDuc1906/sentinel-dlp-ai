"""Làm giàu sự kiện: quét nội dung tệp để gắn PII và điểm nhạy cảm."""
from .detectors import scan_text
from .file_extractor import file_entropy, read_text

FILE_KINDS = ("file_created", "file_modified", "file_moved", "usb_write")


def enrich(ev, cfg):
    if "pii" in ev:          # sự kiện mô phỏng đã có sẵn
        ev.setdefault("sensitivity", 0)
        ev.setdefault("entropy", 0.0)
        return ev
    if ev["kind"] in FILE_KINDS:
        path = ev.get("dest_path") or ev.get("path")
        if path:
            ev["entropy"] = round(file_entropy(path), 2)
            text = read_text(path, cfg["max_file_mb"], force=(ev["kind"] == "file_moved"))
            if text:
                r = scan_text(text)
                ev["pii"], ev["samples"], ev["sensitivity"] = (
                    r["counts"], r["samples"], r["sensitivity"])
    ev.setdefault("pii", {})
    ev.setdefault("sensitivity", 0)
    ev.setdefault("entropy", 0.0)
    return ev
