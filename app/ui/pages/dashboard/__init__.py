"""Gói phân hệ Dashboard SOC v2.1."""
from .kpi_section import KpiSectionWidget
from .page import DashboardPage
from .protection_health import ProtectionHealthWidget
from .recent_alerts import RecentAlertsWidget
from .threat_analytics import BehaviorBar, ThreatAnalyticsWidget

__all__ = [
    "BehaviorBar",
    "DashboardPage",
    "KpiSectionWidget",
    "ProtectionHealthWidget",
    "RecentAlertsWidget",
    "ThreatAnalyticsWidget",
]
