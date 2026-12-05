"""Làm giàu sự kiện: quét nội dung tệp để gắn PII, mức độ nhạy cảm và trạng thái trích xuất."""
from .detectors import scan_text, sensitivity_level
from .file_extractor import extract_text, file_entropy

FILE_KINDS = ("file_created", "file_modified", "file_moved", "usb_write")


def enrich(ev, cfg):
    if "pii" in ev:          # sự kiện mô phỏng đã có sẵn
        ev.setdefault("sensitivity", 0)
        ev.setdefault("sensitivity_level", sensitivity_level(int(ev["sensitivity"])))
        ev.setdefault("entropy", 0.0)
        return ev
    if ev["kind"] in FILE_KINDS:
        path = ev.get("dest_path") or ev.get("path")
        if path:
            ev["entropy"] = round(file_entropy(path), 2)
            ext_res = extract_text(
                path,
                max_mb=cfg["max_file_mb"],
                force=(ev["kind"] == "file_moved"),
            )
            ev["extract_status"] = ext_res.status
            if ext_res.error:
                ev["extract_error"] = ext_res.error
            if ext_res.text:
                r = scan_text(ext_res.text)
                ev["pii"] = r["counts"]
                ev["samples"] = r["samples"]
                ev["sensitivity"] = r["sensitivity"]
                ev["sensitivity_level"] = r["sensitivity_level"]
    ev.setdefault("pii", {})
    ev.setdefault("sensitivity", 0)
    ev.setdefault("sensitivity_level", sensitivity_level(int(ev["sensitivity"])))
    ev.setdefault("entropy", 0.0)
    return ev
