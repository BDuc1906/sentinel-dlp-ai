"""Dashboard web cục bộ:  streamlit run dashboard/app.py  (chỉ lắng nghe localhost)."""
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from agent.actions import list_quarantine, restore_file  # noqa: E402
from agent.config import load_config  # noqa: E402
from agent.db import Database  # noqa: E402

SEV_VI = {"high": "Cao", "medium": "Trung bình", "info": "Thấp"}
ACT_VI = {"quarantine": "Cách ly tệp", "block_process": "Kết thúc tiến trình",
          "ask_user": "Cần bạn quyết định", "notify": "Chỉ thông báo", "none": "Không"}
STATUS_VI = {"open": "Mới", "handled": "Đã xử lý", "dismissed": "Bỏ qua",
             "false_positive": "Báo động giả"}

st.set_page_config(page_title="DLP Agent", page_icon="🛡️", layout="wide")
cfg = load_config()
db = Database(cfg["db_path"])
page = st.sidebar.radio("Trang", ["Tổng quan", "Cảnh báo", "Sự kiện", "Cách ly", "Cấu hình"])
auto = st.sidebar.checkbox("Tự làm mới (5 giây)", value=False)


def ts_fmt(t):
    return time.strftime("%d/%m %H:%M:%S", time.localtime(t)) if t else ""


if page == "Tổng quan":
    st.title("🛡️ DLP Agent: bảo vệ dữ liệu cá nhân")
    beat = float(db.get_status("heartbeat", 0) or 0)
    alive = time.time() - beat < 15
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Trạng thái agent", "Đang chạy" if alive else "Không chạy")
    by_sev = {r["k"]: r["n"] for r in db.count_alerts_by("severity")}
    c2.metric("Cảnh báo cao", by_sev.get("high", 0))
    c3.metric("Cảnh báo trung bình", by_sev.get("medium", 0))
    c4.metric("Chờ xử lý", sum(r["n"] for r in db.count_alerts_by("status") if r["k"] == "open"))
    st.subheader("Cảnh báo theo luật")
    rules = db.count_alerts_by("rule")
    if rules:
        st.bar_chart(pd.DataFrame(rules).set_index("k")["n"])
    else:
        st.info("Chưa có cảnh báo nào.")
    st.subheader("Cảnh báo gần đây")
    rows = db.list_alerts(limit=10)
    if rows:
        st.dataframe(pd.DataFrame([{"Thời gian": ts_fmt(r["ts"]), "Mức": SEV_VI[r["severity"]],
                                    "Điểm": r["score"], "Nội dung": r["title"]} for r in rows]),
                     use_container_width=True, hide_index=True)

elif page == "Cảnh báo":
    st.title("Cảnh báo")
    flt = st.selectbox("Trạng thái", ["open", "tất cả"], format_func=lambda x: STATUS_VI.get(x, x))
    rows = db.list_alerts(None if flt == "tất cả" else "open")
    if not rows:
        st.success("Không có cảnh báo.")
    else:
        st.dataframe(pd.DataFrame([{"ID": r["id"], "Thời gian": ts_fmt(r["ts"]),
                                    "Mức": SEV_VI[r["severity"]], "Điểm": r["score"],
                                    "Trạng thái": STATUS_VI.get(r["status"], r["status"]),
                                    "Nội dung": r["title"]} for r in rows]),
                     use_container_width=True, hide_index=True)
        aid = st.selectbox("Chọn cảnh báo để xem chi tiết", [r["id"] for r in rows])
        a = db.get_alert(aid)
        st.subheader(f"#{a['id']}: {a['title']}")
        st.write(f"**Mức:** {SEV_VI[a['severity']]} ({a['score']}/100) | **Luật:** `{a['rule']}` | "
                 f"**Giải thích bởi:** {'LLM' if a['llm_used'] else 'mẫu cố định'}")
        st.info(a["explanation"])
        st.write(f"**Tệp:** `{a['path']}`  \n**Tiến trình:** {a['process']} (PID {a['pid']})")
        st.write("**Dữ liệu cá nhân phát hiện (đã che):**", json.loads(a["pii"] or "{}"))
        with st.expander("Chi tiết kỹ thuật"):
            st.json(json.loads(a["details"] or "{}"))
        st.write(f"**Đề xuất:** {ACT_VI.get(a['suggested_action'], a['suggested_action'])}")
        for act in db.actions_for_alert(a["id"]):
            st.write(f"Hành động #{act['id']} `{act['action']}` → `{act['target']}`: "
                     f"**{act['status']}** {act['result'] or ''}")
            if act["status"] == "pending" and st.button(
                    f"Đồng ý thực hiện: {ACT_VI.get(act['action'])}", key=f"ap{act['id']}"):
                db.set_action_status(act["id"], "approved")
                db.set_alert_status(a["id"], "handled")
                st.rerun()
        b1, b2, b3 = st.columns(3)
        if b1.button("Bỏ qua", key="dis"):
            for act in db.actions_for_alert(a["id"]):
                if act["status"] == "pending":
                    db.set_action_status(act["id"], "rejected")
            db.set_alert_status(a["id"], "dismissed")
            st.rerun()
        if b2.button("Đánh dấu báo động giả", key="fp"):
            db.set_alert_status(a["id"], "false_positive")
            st.rerun()
        if b3.button("Đã xử lý", key="done"):
            db.set_alert_status(a["id"], "handled")
            st.rerun()

elif page == "Sự kiện":
    st.title("Nhật ký sự kiện")
    kinds = ["(tất cả)", "file_created", "file_modified", "file_moved", "file_deleted",
             "usb_inserted", "usb_write", "process_access", "process_net"]
    k = st.selectbox("Loại sự kiện", kinds)
    ev = db.list_events(500, None if k == "(tất cả)" else k)
    if ev:
        st.dataframe(pd.DataFrame([{"Thời gian": ts_fmt(e["ts"]), "Loại": e["kind"],
                                    "Tệp": e["path"], "Tiến trình": e["process"],
                                    "Độ nhạy": e["sensitivity"], "PII": e["pii"]} for e in ev]),
                     use_container_width=True, hide_index=True)
    else:
        st.info("Chưa có sự kiện.")

elif page == "Cách ly":
    st.title("Tệp đã cách ly")
    items = list_quarantine(cfg["quarantine_dir"])
    if not items:
        st.info("Không có tệp nào đang bị cách ly.")
    for i, it in enumerate(items):
        c1, c2 = st.columns([5, 1])
        c1.write(f"`{Path(it['file']).name}`  \n→ gốc: `{it['original']}`  \n{ts_fmt(it['time'])}")
        if c2.button("Khôi phục", key=f"rs{i}"):
            try:
                st.success(f"Đã khôi phục về {restore_file(it['file'])}")
            except Exception as e:  # noqa: BLE001
                st.error(f"Không khôi phục được: {e}")
            time.sleep(1)
            st.rerun()

else:
    st.title("Cấu hình")
    st.caption(f"Tệp: {cfg['_path']}. Cần khởi động lại agent sau khi lưu.")
    raw = Path(cfg["_path"]).read_text(encoding="utf-8")
    text = st.text_area("config.json", raw, height=450)
    if st.button("Lưu cấu hình"):
        try:
            json.loads(text)
            Path(cfg["_path"]).write_text(text, encoding="utf-8")
            st.success("Đã lưu.")
        except json.JSONDecodeError as e:
            st.error(f"JSON không hợp lệ: {e}")

if auto:
    time.sleep(5)
    st.rerun()
