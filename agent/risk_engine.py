"""Động cơ phát hiện hành vi rủi ro 3 tầng:
- Tầng 1: Deterministic Rule Engine (R01-R10)
- Tầng 2: UEBA Behavioral ML (Isolation Forest R11)
- Tầng 3: Hybrid Risk Engine (Tương quan chuỗi + Ngữ cảnh + Độ tin cậy + 4 mức rủi ro)
"""
import os
from collections import deque
from typing import Any, Dict, List

from .correlator import SequenceCorrelator
from .file_extractor import ARCHIVE_EXT, SCAN_EXT
from .ueba import UEBAEngine

DISGUISE_EXT = {".tmp", ".dat", ".bin", ".bak", ".old", ".dll", ".sys", ".jpg", ".png", ".enc", ".locked"}


def severity(score, th):
    """Phân cấp 4 mức độ rủi ro chuẩn: low, medium, high, critical."""
    if score >= th.get("critical", 85):
        return "critical"
    if score >= th.get("high", 70):
        return "high"
    return "medium" if score >= th.get("alert_min", 40) else "low"


def _ext(p):
    if not p:
        return ""
    e = os.path.splitext(p)[1].lower()
    if not e and os.path.basename(p).startswith("."):
        return os.path.basename(p).lower()
    return e


def _norm(p):
    return os.path.normcase(os.path.normpath(p))


class RiskEngine:
    def __init__(self, cfg):
        self.th = cfg["thresholds"]
        self.trusted = set(cfg.get("trusted_processes", []))
        self.monitored_apps = set(cfg.get("monitored_apps", []))
        self.usb = deque()        # (ts, path, sens)
        self.moved = deque()      # (ts, new_ext)
        self.deleted = deque()    # ts
        self.access = deque()     # (ts, pid, file)
        self.recent_sensitive = {}  # path -> ts
        self.r04_paths = {}         # path -> ts đã báo R04 (để R01 không báo trùng)
        self.cool = {}
        self._max_ts = 0.0
        self.ueba = UEBAEngine(cfg.get("ueba_model_path"))
        self.correlator = SequenceCorrelator(window_sec=300)

    # ---------- tiện ích ----------
    def _expire(self, ts):
        ref_ts = max(float(ts), self._max_ts)
        self._max_ts = ref_ts
        for dq, win, key in ((self.usb, 60, 0), (self.moved, 30, 0), (self.deleted, 30, None),
                             (self.access, 30, 0)):
            while dq and ref_ts - (dq[0] if key is None else dq[0][key]) > win:
                dq.popleft()
        for p in [p for p, t in self.recent_sensitive.items() if ref_ts - t > 600]:
            del self.recent_sensitive[p]
        for p in [p for p, t in self.r04_paths.items() if ref_ts - t > 600]:
            del self.r04_paths[p]

    def _ok(self, rule, key, ts):
        k = (rule, key)
        ref_ts = max(float(ts), self._max_ts)
        if ref_ts - self.cool.get(k, -1e18) < self.th["cooldown_sec"]:
            return False
        self.cool[k] = ref_ts
        return True

    def _alert(self, ev, rule, score, title, action, **kw):
        proc = ev.get("process") or {}
        final_score = int(max(0, min(100, round(score))))
        return {
            "ts": ev.get("ts"),
            "rule": rule,
            "score": final_score,
            "severity": severity(final_score, self.th),
            "title": title,
            "path": ev.get("dest_path") or ev.get("path"),
            "process": proc.get("name"),
            "pid": proc.get("pid"),
            "pii": ev.get("pii", {}),
            "suggested_action": action,
            "details": kw.get("details", {}),
        }

    # ---------- đánh giá 3 tầng ----------
    def evaluate(self, ev: Dict[str, Any]) -> List[Dict[str, Any]]:
        try:
            ts = float(ev.get("ts") or 0)
        except (TypeError, ValueError):
            ts = 0.0
        kind = ev["kind"]
        sens = int(ev.get("sensitivity", 0) or 0)
        th = self.th
        tier1_alerts: List[Dict[str, Any]] = []
        self._expire(ts)
        path = ev.get("dest_path") or ev.get("path")
        entropy = float(ev.get("entropy", 0.0) or 0.0)

        # Tương quan chuỗi sự kiện (đa nguồn: file, tiến trình, USB, mạng)
        corr = self.correlator.observe(ev)

        if kind in ("usb_removed", "usb_unplugged", "usb_ejected"):
            # Cập nhật trạng thái tháo USB vào bộ đặc trưng UEBA, không sinh cảnh báo tháo USB
            self.ueba.extractor.push_event(ev)
            return []

        if kind in ("file_created", "file_modified", "file_moved", "usb_write") \
                and sens >= th["sens_min"] and path:
            self.recent_sensitive[_norm(path)] = ts

        # ---------- TẦNG 1: DETERMINISTIC RULE ENGINE (R01 - R10) ----------
        covered_by_r04 = bool(path) and _ext(path) in ARCHIVE_EXT and (
            kind == "file_created" or _norm(path) in self.r04_paths)
        if kind in ("file_created", "file_modified") and sens > 0 and not covered_by_r04:
            s = 10 + 0.35 * sens
            if s >= th["alert_min"] and self._ok("R01", path, ts):
                tier1_alerts.append(self._alert(
                    ev, "R01_SENSITIVE_FILE", s,
                    "Tệp chứa nhiều dữ liệu cá nhân nhạy cảm", "notify",
                    details={"reasons": [f"Điểm nhạy cảm PII đạt {sens}/100 vượt ngưỡng R01"], "tier": "tier1_rule", "confidence": 0.85},
                ))

        if kind in ("file_created", "file_modified") and entropy >= 7.6 and _ext(path) not in ARCHIVE_EXT:
            if self._ok("R10", path, ts):
                tier1_alerts.append(self._alert(
                    ev, "R10_HIGH_ENTROPY_ENCRYPTED", 75,
                    f"Tệp có độ hỗn loạn rất cao ({entropy}/8.0 - nghi ngờ mã hóa/Ransomware)",
                    "ask_user",
                    details={"entropy": entropy, "reasons": [f"Shannon Entropy {entropy}/8.0 >= 7.6 trên định dạng không nén"], "tier": "tier1_rule", "confidence": 0.86},
                ))

        if kind == "file_created" and _ext(path) in ARCHIVE_EXT:
            n_recent = len(self.recent_sensitive)
            if sens > 0 or n_recent >= 3:
                s = 35 + 0.5 * sens + (10 if n_recent >= 3 else 0)
                if self._ok("R04", path, ts):
                    self.r04_paths[_norm(path)] = ts
                    tier1_alerts.append(self._alert(
                        ev, "R04_ARCHIVE_SENSITIVE", s,
                        "Tạo tệp nén chứa/ngay sau khi truy cập dữ liệu nhạy cảm",
                        "quarantine",
                        details={
                            "recent_sensitive_files": n_recent,
                            "reasons": [f"Tệp nén chứa PII (sens={sens}) hoặc tạo ngay sau {n_recent} tệp nhạy cảm"],
                            "tier": "tier1_rule",
                            "confidence": 0.90,
                        },
                    ))

        if kind == "file_moved":
            src, dst = ev.get("path"), ev.get("dest_path")
            if _ext(src) in SCAN_EXT and _ext(dst) in DISGUISE_EXT and sens >= th["sens_min"]:
                s = 35 + 0.4 * sens
                if self._ok("R06", dst, ts):
                    tier1_alerts.append(self._alert(
                        ev, "R06_EXTENSION_DISGUISE", s,
                        "Đổi đuôi tệp nhạy cảm sang loại khó nhận biết", "quarantine",
                        details={"reasons": [f"Đổi phần mở rộng từ '{_ext(src)}' sang '{_ext(dst)}' trên tệp nhạy cảm"], "tier": "tier1_rule", "confidence": 0.88},
                    ))
            if _ext(src) in SCAN_EXT and _ext(dst) != _ext(src):
                self.moved.append((ts, _ext(dst)))
                same = sum(1 for _, e in self.moved if e == _ext(dst))
                if same >= th["ransom_files"] and self._ok("R07", _ext(dst), ts):
                    tier1_alerts.append(self._alert(
                        ev, "R07_RANSOM_LIKE_RENAME", 80,
                        f"Hàng loạt tệp bị đổi sang đuôi '{_ext(dst)}' (nghi mã hóa/phá hoại)",
                        "ask_user",
                        details={"count": same, "new_ext": _ext(dst), "reasons": [f"{same} tệp bị đổi cùng sang đuôi '{_ext(dst)}' trong 30s"], "tier": "tier1_rule", "confidence": 0.92},
                    ))

        if kind == "file_deleted":
            self.deleted.append(ts)
            if len(self.deleted) >= th["mass_delete_files"] and self._ok("R08", "all", ts):
                tier1_alerts.append(self._alert(
                    ev, "R08_MASS_DELETE", 55,
                    "Xóa hàng loạt tệp trong thời gian ngắn", "ask_user",
                    details={"count": len(self.deleted), "reasons": [f"Xóa {len(self.deleted)} tệp trong 30s"], "tier": "tier1_rule", "confidence": 0.82},
                ))

        if kind == "usb_write":
            self.usb.append((ts, path, sens))
            s = 25 + 0.5 * sens
            if s >= th["alert_min"] and self._ok("R02", path, ts):
                tier1_alerts.append(self._alert(
                    ev, "R02_SENSITIVE_TO_USB", s,
                    "Ghi tệp chứa dữ liệu nhạy cảm ra thiết bị USB", "ask_user",
                    details={"reasons": [f"Ghi tệp có PII (sens={sens}) ra thiết bị USB"], "tier": "tier1_rule", "confidence": 0.88},
                ))
            if len(self.usb) >= th["mass_usb_files"]:
                mx = max(x[2] for x in self.usb)
                s = 60 + min(15, len(self.usb) - th["mass_usb_files"]) + 0.2 * mx
                if self._ok("R03", "all", ts):
                    tier1_alerts.append(self._alert(
                        ev, "R03_MASS_USB_COPY", s,
                        "Sao chép hàng loạt tệp ra USB", "ask_user",
                        details={"files": len(self.usb), "max_sensitivity": mx, "reasons": [f"Ghi {len(self.usb)} tệp ra USB trong 60s"], "tier": "tier1_rule", "confidence": 0.89},
                    ))
            if _ext(path) in ARCHIVE_EXT and sens > 0 and self._ok("R04U", path, ts):
                self.r04_paths[_norm(path)] = ts
                tier1_alerts.append(self._alert(
                    ev, "R04_ARCHIVE_SENSITIVE", 55 + 0.3 * sens,
                    "Ghi tệp nén chứa dữ liệu nhạy cảm ra USB", "quarantine",
                    details={"reasons": [f"Ghi tệp nén chứa dữ liệu nhạy cảm ra USB (sens={sens})"], "tier": "tier1_rule", "confidence": 0.92},
                ))

        proc = (ev.get("process") or {})
        pname = (proc.get("name") or "").lower()
        is_monitored = pname in self.monitored_apps
        if kind == "process_access" and pname not in self.trusted:
            for f in ev.get("files", []):
                self.access.append((ts, proc.get("pid"), f))
            files = {f for _, pid, f in self.access if pid == proc.get("pid")}
            hit = any(_norm(f) in self.recent_sensitive for f in files)
            # Ứng dụng đồng bộ/trình duyệt quen thuộc chỉ báo R05 nếu chạm tệp nhạy cảm
            if len(files) >= th["mass_access_files"] and (not is_monitored or hit) and self._ok("R05", proc.get("pid"), ts):
                s = 45 + min(20, len(files) - th["mass_access_files"]) + (15 if hit else 0)
                tier1_alerts.append(self._alert(
                    ev, "R05_MASS_FILE_ACCESS", s,
                    f"Tiến trình lạ '{proc.get('name')}' truy cập hàng loạt tệp",
                    "block_process",
                    details={"files": len(files), "touches_sensitive": hit, "reasons": [f"Tiến trình '{proc.get('name')}' mở {len(files)} tệp trong 30s"], "tier": "tier1_rule", "confidence": 0.87},
                ))

        if kind == "process_net" and pname not in self.trusted:
            files = ev.get("files", [])
            hit = any(_norm(f) in self.recent_sensitive for f in files)
            # Trình duyệt/cloud sync mở 1-2 tệp không nhạy cảm (vd index.html) không bị báo R09
            if files and (not is_monitored or hit or len(files) >= 5) and self._ok("R09", proc.get("pid"), ts):
                s = 55 + (20 if hit else 0) + (5 if len(files) >= th["mass_access_files"] else 0)
                tier1_alerts.append(self._alert(
                    ev, "R09_NET_WITH_FILES", s,
                    f"Tiến trình '{proc.get('name')}' vừa mở tệp vừa kết nối mạng ngoài",
                    "block_process",
                    details={"remote": ev.get("remote", [])[:5], "touches_sensitive": hit, "reasons": [f"Tiến trình mở {len(files)} tệp và kết nối IP ngoài {ev.get('remote', [])[:3]}"], "tier": "tier1_rule", "confidence": 0.89},
                ))

        # ---------- TẦNG 2: UEBA BEHAVIORAL ML (ISOLATION FOREST R11) ----------
        ueba_res = {"score": 0, "is_anomalous": False, "factors": [], "percentile_band": "N/A", "feature_snapshot": {}}
        if kind in ("file_created", "file_modified", "file_moved", "usb_write"):
            ueba_res = self.ueba.evaluate_event_detailed(ev)

        ueba_score = int(ueba_res.get("score", 0))
        is_anom = bool(ueba_res.get("is_anomalous", False))
        factors = list(ueba_res.get("factors", []))
        has_risk_context = (
            sens > 0
            or len(self.access) >= 5
            or entropy >= 7.0
            or (kind == "usb_write" and (sens > 0 or len(self.usb) >= 6))
            or bool(corr["chains_detected"])
        )

        # ---------- TẦNG 3: HYBRID RISK ENGINE (FUSION + CONTEXT + SEQUENCE) ----------
        tier1_rules_fired = [a["rule"] for a in tier1_alerts]
        for al in tier1_alerts:
            det = al.setdefault("details", {})
            reasons = list(det.get("reasons", []))
            base_conf = float(det.get("confidence", 0.85))

            bonus = 0
            if is_anom and has_risk_context:
                bonus += min(10, max(2, (ueba_score - 55) // 4))
                base_conf += 0.08
                for f in factors[:3]:
                    if f not in reasons:
                        reasons.append(f"[UEBA] {f}")
            if corr["chains_detected"]:
                bonus += corr["chain_bonus"] // 2
                base_conf += 0.07
                for r in corr["chain_reasons"]:
                    if r not in reasons:
                        reasons.append(f"[Chuỗi] {r}")

            fused_score = max(th["alert_min"], min(100, al["score"] + bonus))
            al["score"] = int(fused_score)
            al["severity"] = severity(fused_score, th)
            det["reasons"] = reasons
            det["confidence"] = round(min(0.99, base_conf), 2)
            det["evidence_events"] = corr["evidence_events"]
            det["tier_breakdown"] = {
                "tier1_rules": tier1_rules_fired,
                "tier2_ueba_score": ueba_score,
                "tier2_band": ueba_res.get("percentile_band", "N/A"),
                "tier3_chain_bonus": corr["chain_bonus"],
                "correlated_chains": corr["chains_detected"],
            }

        out: List[Dict[str, Any]] = list(tier1_alerts)

        # R11 UEBA Anomaly (Tầng 2 + Tầng 3 context filter)
        if is_anom and ueba_score >= th.get("ueba_min", 60) and has_risk_context and self._ok("R11", "ueba", ts):
            fused_ueba = min(100, ueba_score + (corr["chain_bonus"] // 2 if corr["chains_detected"] else 0))
            reasons = [f"[UEBA] {f}" for f in factors] or [
                f"Vector hành vi rơi vào phân vị bất thường {ueba_res.get('percentile_band')}"
            ]
            reasons.extend(f"[Chuỗi] {r}" for r in corr["chain_reasons"])
            conf = round(min(0.97, 0.72 + (0.12 if sens > 0 else 0.0) + (0.10 if corr["chains_detected"] else 0.0)), 2)
            out.append(self._alert(
                ev,
                "R11_UEBA_ANOMALY",
                fused_ueba,
                f"Hành vi bất thường so với thói quen nền (UEBA Score: {fused_ueba}/100)",
                "ask_user",
                details={
                    "anomaly_score": fused_ueba,
                    "factors": factors,
                    "reasons": reasons,
                    "confidence": conf,
                    "evidence_events": corr["evidence_events"],
                    "tier_breakdown": {
                        "tier1_rules": tier1_rules_fired,
                        "tier2_ueba_score": ueba_score,
                        "tier2_band": ueba_res.get("percentile_band", "N/A"),
                        "tier3_chain_bonus": corr["chain_bonus"],
                        "correlated_chains": corr["chains_detected"],
                    },
                },
            ))

        # Phát hiện chuỗi tấn công đa giai đoạn bởi Hybrid (khi chưa bị Tier 1 hoặc R11 gắn nhãn)
        if corr["chains_detected"] and not out:
            chain_key = corr["chains_detected"][0]
            if self._ok("HYBRID", chain_key, ts):
                base_chain_score = 45 + corr["chain_bonus"] + (15 if sens >= th["sens_min"] else 0) + (12 if ueba_score >= 50 else 0)
                act = "quarantine" if (kind == "usb_write" or (path and path.lower().endswith((".zip", ".rar", ".7z")))) else (
                    "block_process" if (kind == "process_net" and proc.get("pid") and pname not in self.trusted) else "ask_user"
                )
                reasons = [f"[Chuỗi] {r}" for r in corr["chain_reasons"]]
                if factors:
                    reasons.extend(f"[UEBA] {f}" for f in factors[:2])
                conf = round(min(0.95, 0.78 + (0.08 if ueba_score >= 50 else 0.0) + (0.07 if sens >= th["sens_min"] else 0.0)), 2)
                out.append(self._alert(
                    ev,
                    "HYBRID_BEHAVIOR_CHAIN",
                    base_chain_score,
                    f"Phát hiện chuỗi hành vi rủi ro đa giai đoạn ({', '.join(corr['chains_detected'])})",
                    act,
                    details={
                        "reasons": reasons,
                        "confidence": conf,
                        "evidence_events": corr["evidence_events"],
                        "tier_breakdown": {
                            "tier1_rules": [],
                            "tier2_ueba_score": ueba_score,
                            "tier2_band": ueba_res.get("percentile_band", "N/A"),
                            "tier3_chain_bonus": corr["chain_bonus"],
                            "correlated_chains": corr["chains_detected"],
                        },
                    },
                ))

        return out
