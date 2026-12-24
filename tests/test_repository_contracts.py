import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class RepositoryContractTests(unittest.TestCase):
    def test_primary_entrypoints_remain_at_repository_root(self):
        self.assertTrue((ROOT / "main.py").is_file())
        self.assertTrue((ROOT / "soc_unified_8080_live.py").is_file())
        self.assertTrue((ROOT / "index.html").is_file())
        self.assertTrue((ROOT / "src" / "soc_tool" / "attack_engine.py").is_file())

    def test_cli_entrypoint_delegates_to_soc_tool(self):
        source = (ROOT / "main.py").read_text(encoding="utf-8")
        self.assertIn(
            "from src.soc_tool.attack_engine import main as attack_main",
            source,
        )

    def test_live_service_keeps_port_8080_contract(self):
        source = (ROOT / "soc_unified_8080_live.py").read_text(encoding="utf-8")
        self.assertRegex(
            source,
            re.compile(r"socketio\.run\(app,\s*host=['\"]0\.0\.0\.0['\"],\s*port=8080"),
        )

    def test_live_http_routes_remain_available(self):
        source = (ROOT / "soc_unified_8080_live.py").read_text(encoding="utf-8")
        for route in (
            "/api/live/events",
            "/api/live/packets",
            "/api/live/correlation",
        ):
            with self.subTest(route=route):
                self.assertIn(route, source)

    def test_live_socket_events_remain_available(self):
        source = (ROOT / "soc_unified_8080_live.py").read_text(encoding="utf-8")
        for event in (
            "soc_bootstrap",
            "soc_event",
            "packet_event",
            "correlation_event",
        ):
            with self.subTest(event=event):
                self.assertIn(event, source)

    def test_core_runtime_dependencies_are_declared(self):
        requirements = {
            line.strip().lower()
            for line in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        }
        for dependency in ("flask", "flask-socketio", "eventlet", "paramiko"):
            with self.subTest(dependency=dependency):
                self.assertTrue(
                    any(line.split("==")[0].split(">=")[0] == dependency for line in requirements),
                    msg=f"Missing runtime dependency: {dependency}",
                )


if __name__ == "__main__":
    unittest.main()
