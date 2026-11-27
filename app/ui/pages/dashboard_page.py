"""DashboardPage facade tương thích ngược - chuyển tiếp sang module app.ui.pages.dashboard."""
from .dashboard import (
    BehaviorBar,
    DashboardPage,
    KpiSectionWidget,
    ProtectionHealthWidget,
    RecentAlertsWidget,
    ThreatAnalyticsWidget,
)

__all__ = [
    "BehaviorBar",
    "DashboardPage",
    "KpiSectionWidget",
    "ProtectionHealthWidget",
    "RecentAlertsWidget",
    "ThreatAnalyticsWidget",
]
