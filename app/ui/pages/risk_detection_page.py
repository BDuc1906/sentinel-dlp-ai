"""RiskDetectionPage facade tương thích ngược - chuyển tiếp sang module app.ui.pages.risk_detection."""
from .risk_detection import (
    ModelStatusWidget,
    RULE_CATALOG,
    RiskDetectionPage,
    RulesTabWidget,
    UebaTabWidget,
)

__all__ = [
    "ModelStatusWidget",
    "RULE_CATALOG",
    "RiskDetectionPage",
    "RulesTabWidget",
    "UebaTabWidget",
]
