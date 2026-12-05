"""app.theme.icons: Trình quản lý biểu tượng tập trung chuẩn Lucide Outline Enterprise.
Hỗ trợ đổi màu động (recoloring), lưu bộ nhớ đệm (caching) và hiển thị sắc nét ở mọi độ phân giải.
"""
from pathlib import Path
from typing import Dict, Optional, Tuple

from PySide6.QtCore import QByteArray, QSize, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer

from shared.paths import get_bundle_dir, get_resource_path

ROOT_DIR = get_bundle_dir()
ICONS_DIR = get_resource_path("resources", "icons", "ui")
BRANDING_DIR = get_resource_path("resources", "branding")

# Màu chuẩn thương hiệu theo đặc tả Lucide Minimal Enterprise
COLOR_DEFAULT = "#94A3B8"   # Slate 400 (Mặc định)
COLOR_ACTIVE = "#22D3EE"    # Cyan (Đang chọn/Nổi bật)
COLOR_SUCCESS = "#34D399"   # Emerald (An toàn/Đạt chuẩn)
COLOR_WARNING = "#FBBF24"   # Amber (Cảnh báo)
COLOR_CRITICAL = "#F87171"  # Red (Nguy hiểm/Sự cố)
COLOR_WHITE = "#FFFFFF"

_PIXMAP_CACHE: Dict[Tuple[str, str, int], QPixmap] = {}
_ICON_CACHE: Dict[Tuple[str, str, int], QIcon] = {}


def get_pixmap(name: str, color: Optional[str] = None, size: int = 20) -> QPixmap:
    """Tạo hoặc nạp QPixmap sắc nét từ SVG với màu và kích thước tùy chọn.
    
    Args:
        name: Tên biểu tượng (ví dụ: 'dashboard', 'shield-check', 'logo')
        color: Mã màu HEX (mặc định là COLOR_DEFAULT: #94A3B8)
        size: Kích thước pixel (mặc định 20px)
    """
    if color is None:
        color = COLOR_DEFAULT

    cache_key = (name, color, size)
    if cache_key in _PIXMAP_CACHE:
        return _PIXMAP_CACHE[cache_key]

    # Tìm file SVG
    svg_path = ICONS_DIR / f"{name}.svg"
    if not svg_path.exists():
        if name == "logo" or name == "logo-symbol":
            svg_path = BRANDING_DIR / "logo.svg"
        else:
            # Fallback nếu không tìm thấy
            svg_path = ICONS_DIR / "shield-check.svg"

    if not svg_path.exists():
        pix = QPixmap(size, size)
        pix.fill(Qt.transparent)
        _PIXMAP_CACHE[cache_key] = pix
        return pix

    try:
        svg_raw = svg_path.read_text(encoding="utf-8")
        # Thay thế currentColor bằng màu được yêu cầu (trừ trường hợp logo có dải màu riêng)
        if name != "logo":
            svg_colored = svg_raw.replace('currentColor', color).replace('stroke="#38BDF8"', f'stroke="{color}"')
        else:
            svg_colored = svg_raw

        renderer = QSvgRenderer(QByteArray(svg_colored.encode("utf-8")))
        pixmap = QPixmap(size, size)
        pixmap.fill(Qt.transparent)

        painter = QPainter(pixmap)
        painter.setRenderHint(QPainter.Antialiasing)
        painter.setRenderHint(QPainter.SmoothPixmapTransform)
        renderer.render(painter)
        painter.end()

        _PIXMAP_CACHE[cache_key] = pixmap
        return pixmap
    except Exception:
        pix = QPixmap(size, size)
        pix.fill(Qt.transparent)
        _PIXMAP_CACHE[cache_key] = pix
        return pix


def get_icon(name: str, color: Optional[str] = None, size: int = 20) -> QIcon:
    """Tạo QIcon với trạng thái bình thường (Normal) và đang chọn (Active)."""
    if color is None:
        color = COLOR_DEFAULT

    cache_key = (name, color, size)
    if cache_key in _ICON_CACHE:
        return _ICON_CACHE[cache_key]

    normal_pix = get_pixmap(name, color=color, size=size)
    active_pix = get_pixmap(name, color=COLOR_ACTIVE, size=size)

    icon = QIcon()
    icon.addPixmap(normal_pix, QIcon.Normal)
    icon.addPixmap(active_pix, QIcon.Active)
    icon.addPixmap(active_pix, QIcon.Selected)

    _ICON_CACHE[cache_key] = icon
    return icon
