"""Thành phần 4 thẻ chỉ số KPI chính của Dashboard v2.1."""
from typing import Any, Dict

from PySide6.QtWidgets import QHBoxLayout, QWidget

from app.theme.palette import CRITICAL, PRIMARY, SUCCESS, WARNING
from app.ui.components.metric_card import MetricCard


class KpiSectionWidget(QWidget):
    """Khung hiển thị 4 thẻ chỉ số KPI tổng hợp cho trung tâm SOC."""

    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(14)

        self.card_agent = MetricCard("TRẠNG THÁI BẢO VỆ", "CHECKING", "Agent và cảm biến hoạt động", PRIMARY)
        self.card_threats_today = MetricCard("CẢNH BÁO HÔM NAY", "0", "Theo dữ liệu thực tế", WARNING)
        self.card_events_window = MetricCard("SỰ KIỆN ĐÃ GIÁM SÁT", "0", "Trong khoảng thời gian đã chọn", PRIMARY)
        self.card_unresolved = MetricCard("SỰ CỐ CHƯA XỬ LÝ", "0", "Mức Critical và High", CRITICAL)

        layout.addWidget(self.card_agent)
        layout.addWidget(self.card_threats_today)
        layout.addWidget(self.card_events_window)
        layout.addWidget(self.card_unresolved)

    def update_kpis(self, agent_status: Dict[str, Any], analytics: Dict[str, Any]):
        is_alive = agent_status.get("is_alive", False)
        if is_alive:
            self.card_agent.set_value("ACTIVE", "Agent và cảm biến hoạt động", is_active=True, active_color=SUCCESS)
        else:
            state_text = agent_status.get("state", "STOPPED").upper()
            self.card_agent.set_value(state_text, "Bảo vệ đang tạm dừng", is_active=False)

        self.card_threats_today.set_value(f"{analytics.get('today_threats', 0)}", "Theo dữ liệu thực tế")
        events_cnt = analytics.get("events_monitored", 0)
        self.card_events_window.set_value(f"{events_cnt:,}", "Trong khoảng thời gian đã chọn")
        self.card_unresolved.set_value(f"{analytics.get('unresolved_incidents', 0)}", "Critical và High chưa xử lý")
