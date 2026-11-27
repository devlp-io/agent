import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core import remote_cli


class RemoteCLITests(unittest.TestCase):
    def test_credentials_save_load_clear_and_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            cred_path = Path(tmp) / "sub" / "credentials.json"
            with mock.patch.object(remote_cli, "_try_keyring_set", return_value=False), mock.patch.object(
                remote_cli, "_try_keyring_get", return_value=""
            ), mock.patch.object(remote_cli, "_try_keyring_delete", return_value=None):
                saved = remote_cli.save_credentials(
                    {"api_url": "https://api.example.com", "device_token": "tok_secret_123", "device_id": "d1"},
                    path=cred_path,
                )
                self.assertEqual(saved, cred_path)
                loaded = remote_cli.load_credentials(path=cred_path)
                self.assertEqual(loaded["device_token"], "tok_secret_123")
                self.assertEqual(loaded["api_url"], "https://api.example.com")
                if os.name == "posix":
                    mode = stat.S_IMODE(cred_path.stat().st_mode)
                    self.assertEqual(mode, 0o600)
                self.assertTrue(remote_cli.clear_credentials(path=cred_path))
                self.assertFalse(cred_path.exists())

    def test_connect_with_token_exchanges_and_persists(self):
        with tempfile.TemporaryDirectory() as tmp:
            cred_path = Path(tmp) / "credentials.json"

            def fake_http_json(url, method="GET", body=None, headers=None, timeout=20.0):
                self.assertEqual(url, "https://somscan.example/api/cli/connect")
                self.assertEqual(method, "POST")
                self.assertEqual(body["token"], "one-time-tok")
                return {
                    "device_token": "dev_tok_abc",
                    "device": {"id": 7, "device_id": body["device_id"], "device_name": "lab-box", "user_id": "u1"},
                }

            with mock.patch.object(remote_cli, "_http_json", side_effect=fake_http_json), mock.patch.object(
                remote_cli, "_try_keyring_set", return_value=False
            ), mock.patch.object(remote_cli, "_try_keyring_get", return_value=""):
                res = remote_cli.connect_with_token(
                    "https://somscan.example/",
                    "one-time-tok",
                    device_name="lab-box",
                    credentials_path=cred_path,
                )
                self.assertEqual(res["device_token"], "dev_tok_abc")
                stored = json.loads(cred_path.read_text(encoding="utf-8"))
                self.assertEqual(stored["device_token"], "dev_tok_abc")
                self.assertEqual(stored["api_url"], "https://somscan.example")


if __name__ == "__main__":
    unittest.main()

