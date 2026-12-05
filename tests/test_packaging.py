"""Kiểm thử kiến trúc đóng gói, phân tách dữ liệu AppData và chuẩn bị Ollama Local AI."""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.controllers.agent_controller import AgentController
from shared import paths


class TestPackagingAndPaths(unittest.TestCase):
    def test_dev_paths_resolution(self):
        with patch.object(paths, "is_frozen", return_value=False):
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop("DLP_DATA_DIR", None)
                app_dir = paths.get_app_dir()
                data_dir = paths.get_data_dir()
                self.assertEqual(app_dir, data_dir)
                self.assertTrue((paths.get_resource_path("resources", "icons", "app_icon.png")).exists())

    def test_frozen_appdata_separation(self):
        tmp_base = Path(tempfile.mkdtemp()).resolve()
        install_dir = (tmp_base / "ProgramFiles" / "Sentinel DLP AI").resolve()
        appdata_dir = (tmp_base / "LocalAppData").resolve()
        install_dir.mkdir(parents=True)
        appdata_dir.mkdir(parents=True)
        (install_dir / "SentinelDLP.exe").write_text("", encoding="utf-8")
        (install_dir / "SentinelAgent.exe").write_text("", encoding="utf-8")
        (install_dir / "config.json").write_text('{"watch_dirs": ["data/sandbox"]}', encoding="utf-8")

        with patch.object(paths, "is_frozen", return_value=True), \
             patch.object(sys, "executable", str(install_dir / "SentinelDLP.exe")), \
             patch.dict(os.environ, {"LOCALAPPDATA": str(appdata_dir)}, clear=False):
            os.environ.pop("DLP_DATA_DIR", None)
            os.environ.pop("DLP_AGENT_CONFIG", None)

            data_dir = paths.get_data_dir()
            self.assertEqual(data_dir, (appdata_dir / paths.APP_DATA_FOLDER_NAME).resolve())
            self.assertNotEqual(data_dir, install_dir)

            cfg_file = paths.ensure_user_config()
            self.assertTrue(cfg_file.exists())
            self.assertEqual(cfg_file.parent, data_dir)

            resolved_db = paths.resolve_data_path("data/agent.db")
            self.assertEqual(resolved_db, data_dir / "data" / "agent.db")

            cmd, cwd = paths.get_agent_launch_command(str(cfg_file))
            self.assertEqual(Path(cmd[0]).resolve(), (install_dir / "SentinelAgent.exe").resolve())
            self.assertIn("--config", cmd)
            self.assertEqual(cwd, data_dir)

    def test_dev_agent_launch_command(self):
        with patch.object(paths, "is_frozen", return_value=False):
            cmd, cwd = paths.get_agent_launch_command()
            self.assertTrue(cmd[1].endswith("run_agent.py"))
            self.assertEqual(cwd, paths.get_app_dir())

    def test_inspect_ollama_environment_states(self):
        with patch.object(AgentController, "find_ollama_executable", return_value=None), \
             patch.object(AgentController, "check_ollama_status", return_value={"available": False, "models": []}):
            env = AgentController.inspect_ollama_environment()
            self.assertEqual(env["state"], "not_installed")
            self.assertFalse(env["installed"])

        with patch.object(AgentController, "find_ollama_executable", return_value="ollama.exe"), \
             patch.object(AgentController, "check_ollama_status", return_value={"available": False, "models": []}):
            env = AgentController.inspect_ollama_environment()
            self.assertEqual(env["state"], "service_stopped")
            self.assertTrue(env["installed"])

        with patch.object(AgentController, "find_ollama_executable", return_value="ollama.exe"), \
             patch.object(AgentController, "check_ollama_status", return_value={"available": True, "models": ["llama3:8b"]}):
            env = AgentController.inspect_ollama_environment(target_model="qwen3.5:4b")
            self.assertEqual(env["state"], "missing_model")
            self.assertFalse(env["model_ready"])

        with patch.object(AgentController, "find_ollama_executable", return_value="ollama.exe"), \
             patch.object(AgentController, "check_ollama_status", return_value={"available": True, "models": ["qwen3.5:4b"]}):
            env = AgentController.inspect_ollama_environment(target_model="qwen3.5:4b")
            self.assertEqual(env["state"], "ready")
            self.assertTrue(env["model_ready"])


if __name__ == "__main__":
    unittest.main()
