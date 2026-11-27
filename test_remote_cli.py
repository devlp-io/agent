import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core import remote_cli


class RemoteCLITests(unittest.TestCase):
    def test_multi_user_profiles_save_switch_and_clear(self):
        with tempfile.TemporaryDirectory() as tmp:
            cred_path = Path(tmp) / "sub" / "credentials.json"
            with mock.patch.object(remote_cli, "_try_keyring_set", return_value=False), mock.patch.object(
                remote_cli, "_try_keyring_get", return_value=""
            ), mock.patch.object(remote_cli, "_try_keyring_delete", return_value=None):
                remote_cli.save_credentials(
                    {"api_url": "https://api.example.com", "device_token": "tok_op1", "user_id": "u1", "username": "op1"},
                    path=cred_path,
                    profile="op1",
                )
                remote_cli.save_credentials(
                    {"api_url": "https://api.example.com", "device_token": "tok_devlp", "user_id": "u2", "username": "devlp"},
                    path=cred_path,
                    profile="devlp",
                )
                if os.name == "posix":
                    mode = stat.S_IMODE(cred_path.stat().st_mode)
                    self.assertEqual(mode, 0o600)

                # Active profile is the latest saved ('devlp')
                self.assertEqual(remote_cli.load_credentials(path=cred_path)["device_token"], "tok_devlp")
                # Switch back to op1
                remote_cli.switch_profile("op1", path=cred_path)
                self.assertEqual(remote_cli.load_credentials(path=cred_path)["device_token"], "tok_op1")

                # Remove op1 only; devlp stays
                self.assertTrue(remote_cli.clear_credentials(path=cred_path, profile="op1"))
                self.assertEqual(remote_cli.load_credentials(path=cred_path)["device_token"], "tok_devlp")
                self.assertTrue(remote_cli.clear_credentials(path=cred_path, remove_all=True))
                self.assertFalse(cred_path.exists())

    def test_connect_with_token_exchanges_and_persists_profile(self):
        with tempfile.TemporaryDirectory() as tmp:
            cred_path = Path(tmp) / "credentials.json"

            def fake_http_json(url, method="GET", body=None, headers=None, timeout=20.0):
                if url.endswith("/api/cli/connect"):
                    self.assertEqual(method, "POST")
                    self.assertEqual(body["token"], "one-time-tok")
                    return {
                        "device_token": "dev_tok_abc",
                        "device": {"id": 7, "device_id": body["device_id"], "device_name": "lab-box", "user_id": "u1"},
                    }
                if url.endswith("/api/cli/me"):
                    return {"user": {"id": "u1", "username": "alice", "email": "alice@somscan.local"}}
                raise AssertionError(f"Unexpected URL {url}")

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
                self.assertEqual(res["profile"], "alice")
                stored = json.loads(cred_path.read_text(encoding="utf-8"))
                self.assertEqual(stored["active_profile"], "alice")
                self.assertEqual(stored["profiles"]["alice"]["device_token"], "dev_tok_abc")


if __name__ == "__main__":
    unittest.main()
