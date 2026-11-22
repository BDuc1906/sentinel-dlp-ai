"""Kiểm thử cảm biến hệ thống: USB Monitor và Process Monitor."""
import os
import unittest
from unittest.mock import MagicMock, patch

from agent.sensors.process_monitor import ProcessMonitor
from agent.sensors.usb_monitor import USBMonitor, _is_removable_win32


class TestSensors(unittest.TestCase):
    def test_usb_monitor_polling(self):
        with patch("agent.sensors.usb_monitor._mounts") as mock_mounts:
            mock_mounts.return_value = {"E:\\"}
            mon = USBMonitor()
            self.assertEqual(mon.known, {"E:\\"})

            # Thêm ổ F:
            mock_mounts.return_value = {"E:\\", "F:\\"}
            new, gone = mon.poll()
            self.assertEqual(new, {"F:\\"})
            self.assertEqual(gone, set())

            # Rút ổ E:
            mock_mounts.return_value = {"F:\\"}
            new, gone = mon.poll()
            self.assertEqual(new, set())
            self.assertEqual(gone, {"E:\\"})

    def test_is_removable_win32_mock(self):
        with patch("ctypes.windll.kernel32.GetDriveTypeW") as mock_gdt:
            mock_gdt.return_value = 2  # DRIVE_REMOVABLE
            self.assertTrue(_is_removable_win32("G:\\"))

            mock_gdt.return_value = 3  # DRIVE_FIXED
            self.assertFalse(_is_removable_win32("C:\\"))

    def test_process_monitor_path_boundary(self):
        emitted = []
        cfg = {
            "watch_dirs": ["C:/Protected"],
            "trusted_processes": ["trusted.exe"]
        }
        pm = ProcessMonitor(cfg, lambda ev: emitted.append(ev))

        # Đường dẫn thư mục bảo vệ phải kết thúc bằng separator chuẩn
        norm_watch = os.path.normcase("C:/Protected".rstrip("\\/") + os.sep)
        self.assertEqual(pm.watch, (norm_watch,))

        # Kiểm tra tiền tố không bị khớp nhầm sang thư mục anh em (sibling)
        sibling = os.path.normcase("C:/Protected_Archive/secret.docx")
        inside = os.path.normcase("C:/Protected/subfolder/secret.docx")

        self.assertFalse(sibling.startswith(pm.watch))
        self.assertTrue(inside.startswith(pm.watch))


if __name__ == "__main__":
    unittest.main()
