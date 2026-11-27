"""IncidentCenterPage facade tương thích ngược - chuyển tiếp sang module app.ui.pages.incident_center."""
from .incident_center import (
    ACTION_NAMES_VI,
    ActionsPanelWidget,
    AlertsTableWidget,
    IncidentCenterPage,
    IncidentDetailWidget,
    STATUS_NAMES_VI,
)

__all__ = [
    "ACTION_NAMES_VI",
    "ActionsPanelWidget",
    "AlertsTableWidget",
    "IncidentCenterPage",
    "IncidentDetailWidget",
    "STATUS_NAMES_VI",
]
