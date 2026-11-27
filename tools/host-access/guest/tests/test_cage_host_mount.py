"""Mount adapter tests; no actual SSH or filesystem mounts."""
import importlib.util
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest import mock

source = Path(__file__).resolve().parents[1] / "cage_host_mount.py"
spec = importlib.util.spec_from_file_location("mount_adapter_test", source)
mount = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mount
spec.loader.exec_module(mount)


class MountConfigTests(unittest.TestCase):
    def test_reuses_pinned_options_and_target(self):
        config = SimpleNamespace(host="100.64.0.20", ssh_user="cageops", ssh_port=22,
                                 identity_file="/home/cage/.ssh/id_ed25519",
                                 known_hosts_file="/home/cage/.config/cage-host/known_hosts",
                                 connect_timeout=10)
        with mock.patch.object(mount.host, "private_open", return_value=mock.MagicMock()):
            text = mount.config_text(config, str(Path("fixture.json").absolute())).decode()
        for option in ("Host cage-work", "HostName 100.64.0.20", "User cageops", "Port 22",
                       "StrictHostKeyChecking yes", "GlobalKnownHostsFile /dev/null",
                       'IdentityFile "/home/cage/.ssh/id_ed25519"',
                       "ProxyJump none", "ForwardAgent no", "PasswordAuthentication no",
                       "ClearAllForwardings yes", "ServerAliveInterval 15"):
            self.assertIn(option + "\n", text)
        self.assertIn("_connect ssh", text)
        self.assertNotIn("allow_other", text)

    def test_nonstandard_account_never_connects(self):
        with mock.patch.object(mount.mcp, "run_ssh") as run:
            with self.assertRaises(mount.host.ClientError):
                mount.prepare("laptop", SimpleNamespace(ssh_user="Administrator"), "fixture")
            run.assert_not_called()

    def test_unknown_outcome_is_not_retried(self):
        with mock.patch.object(mount.mcp, "run_ssh", return_value={"execution_outcome": "unknown"}) as run:
            with self.assertRaises(mount.host.ClientError):
                mount.prepare("laptop", SimpleNamespace(ssh_user="cageops"), "fixture")
            self.assertEqual(run.call_count, 1)

    def test_only_work_directory_is_accepted(self):
        with mock.patch.object(mount.mcp, "run_ssh", return_value={
                "execution_outcome": "succeeded", "stdout": '{"Directory":"C:\\\\Users\\\\cageops"}'}) as run:
            with self.assertRaises(mount.host.ClientError):
                mount.prepare("laptop", SimpleNamespace(ssh_user="cageops"), "fixture")
            self.assertEqual(run.call_count, 1)


if __name__ == "__main__":
    unittest.main()
