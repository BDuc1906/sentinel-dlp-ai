"""Gói phân hệ Incident Center v2.1."""
from .actions_panel import ACTION_NAMES_VI, ActionsPanelWidget
from .alerts_table import AlertsTableWidget
from .incident_detail import STATUS_NAMES_VI, IncidentDetailWidget
from .page import IncidentCenterPage

__all__ = [
    "ACTION_NAMES_VI",
    "ActionsPanelWidget",
    "AlertsTableWidget",
    "IncidentCenterPage",
    "IncidentDetailWidget",
    "STATUS_NAMES_VI",
]
