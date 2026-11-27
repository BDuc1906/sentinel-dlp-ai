"""Thành phần trạng thái và chỉ số mô hình học máy Isolation Forest (Model Status KPI)."""
from typing import Any, Dict, Optional

from PySide6.QtWidgets import QHBoxLayout, QWidget

from app.theme.palette import INFO, PRIMARY, SUCCESS, WARNING
from app.ui.components.metric_card import MetricCard


class ModelStatusWidget(QWidget):
    """Khung hiển thị 4 thẻ KPI trạng thái của mô hình UEBA."""

    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)

        self.card_version = MetricCard("PHIÊN BẢN ĐẶC TRƯNG", "v2.0", "20 Sin/Cos & Velocity Features", PRIMARY)
        self.card_samples = MetricCard("SỐ MẪU BASELINE", "0", "Mẫu hành vi chuẩn", INFO)
        self.card_val_anom = MetricCard("TỶ LỆ BẤT THƯỜNG DỰ KIẾN", "0.0%", "Kiểm định trên tập Validation", WARNING)
        self.card_status = MetricCard("TRẠNG THÁI MÔ HÌNH", "SẴN SÀNG", "Isolation Forest loaded", SUCCESS)

        layout.addWidget(self.card_version)
        layout.addWidget(self.card_samples)
        layout.addWidget(self.card_val_anom)
        layout.addWidget(self.card_status)

    def update_model_metadata(self, meta: Optional[Dict[str, Any]], model_exists: bool):
        if meta:
            n_samples = meta.get("n_samples", 0)
            ver = meta.get("feature_version", "2.0")
            val_anom = meta.get("metrics", {}).get("val_anomaly_rate", 0.05)
            train_date = meta.get("train_date", "")[:16]

            self.card_version.set_value(f"v{ver}", f"Cập nhật: {train_date}")
            self.card_samples.set_value(f"{n_samples}", "Mẫu phân tích bình thường")
            self.card_val_anom.set_value(f"{val_anom:.1%}", "Tỷ lệ dự báo trên Validation")
        else:
            self.card_samples.set_value("Chưa có", "Cần khởi tạo baseline")

        if model_exists:
            self.card_status.set_value("SẴN SÀNG", "Đang trực tiếp suy luận", is_active=True)
        else:
            self.card_status.set_value("CHƯA NẠP", "Cần huấn luyện mô hình", is_active=False)
