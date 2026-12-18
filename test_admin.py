import hashlib
import io
import json
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

admin = runpy.run_path(str(Path(__file__).with_name('panel_admin.py')))


class AdminTest(unittest.TestCase):
    def test_password_flow(self):
        with patch('sys.stdin.isatty',return_value=True), \
             patch('getpass.getpass',side_effect=['','bad','mismatch','abc','abc']):
            auth = admin['prompt']()
        self.assertEqual(auth['username'],'admin')
        expected=hashlib.pbkdf2_hmac('sha256',b'abc',bytes.fromhex(auth['salt']),600000).hex()
        self.assertEqual(auth['password_hash'],expected)
        with tempfile.TemporaryDirectory() as d:
            cfg,info=Path(d)/'cfg',Path(d)/'info'
            with patch('sys.stdin',io.StringIO(json.dumps(auth))):
                admin['configure'](cfg,info,prepared=True)
            self.assertNotIn('abc',info.read_text())
            admin['configure'](cfg,info)
            self.assertEqual(json.loads(cfg.read_text()),auth)
            self.assertRaises(SystemExit,admin['configure'],cfg,info,False,True)
            with patch('sys.stdin.isatty',return_value=True), \
                 patch('getpass.getpass',return_value='رمز ساده'):
                admin['configure'](cfg,info,reset=True)
            self.assertNotEqual(json.loads(cfg.read_text())['session_key'],auth['session_key'])
            self.assertNotIn('رمز ساده',info.read_text())

    def test_no_terminal(self):
        with patch('sys.stdin.isatty',return_value=False):
            self.assertRaises(SystemExit,admin['prompt'])


if __name__=='__main__':
    unittest.main()
