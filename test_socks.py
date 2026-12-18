"""Offline checks. No system account or real credentials are accessed."""
import ast
import asyncio
import json
from pathlib import Path
import runpy
import sys
import tempfile
import types
import unittest
from unittest.mock import patch, Mock
from urllib.parse import unquote, urlsplit

panel = Path(__file__).parent / 'panel'


class SocksTest(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.file = Path(d.name)/'credentials'
        self.file.write_text('SOCKS_HOST=192.0.2.1\nSOCKS_PORT=56996\nSOCKS_USER=mrn\nSOCKS_PASSWORD=old\n')
        marker = Path(d.name)/'user'
        marker.write_text('mrn')
        user = types.SimpleNamespace(pw_uid=999,pw_shell='/usr/sbin/nologin',pw_gid=98)
        group = types.SimpleNamespace(gr_gid=98)
        with patch.dict(sys.modules, pwd=Mock(getpwnam=Mock(return_value=user)),
                        grp=Mock(getgrnam=Mock(return_value=group))):
            self.change = runpy.run_path(str(panel/'helper.py'))['rotate_socks']
        self.run = Mock()
        self.change.__globals__.update(SOCKS=self.file, MARKER=marker, run=self.run)
        mk = tempfile.mkstemp
        p = patch('tempfile.mkstemp',side_effect=lambda **kw: mk(dir=d.name))
        p.start()
        self.addCleanup(p.stop)

    def test_links(self):
        password = '"دو @#%= /?"'
        self.change(password)
        self.run.assert_called_once_with('/usr/sbin/chpasswd',input='mrn:'+password+'\n')
        values = self.change.__globals__['kv'](self.file)
        self.assertEqual(values['SOCKS_PASSWORD'],password)
        for key in ('SOCKS5_URL','SOCKS5H_URL'):
            self.assertEqual(unquote(urlsplit(values[key]).password),password)

    def test_invalid(self):
        for value in ('',' ','a\nroot:other','a\rb','a\x00b','a'*256,'ب'*128):
            self.assertRaises(ValueError,self.change,value)
        self.run.assert_not_called()

    def test_random(self):
        self.change()
        self.assertRegex(self.file.read_text(),r'SOCKS_PASSWORD=[a-f0-9]{32}\n')

    def test_rollback(self):
        with patch('os.replace',side_effect=OSError):
            self.assertRaises(OSError,self.change,'new')
        self.assertEqual(self.run.call_args.kwargs['input'],'mrn:old\n')
        self.assertIn('SOCKS_PASSWORD=old',self.file.read_text())

    def test_form(self):
        # Exercise the actual handler in isolation without importing production credentials.
        source = ast.parse((panel/'app.py').read_text(encoding='utf8'))
        node = next(n for n in source.body if isinstance(n,ast.AsyncFunctionDef) and n.name=='action')
        node.decorator_list=[]
        req = types.SimpleNamespace(session={})
        fields = dict(action='set_socks_password',csrf='token',socks_password='abc',socks_confirm='bad')
        async def form(request):
            return fields
        bridge = Mock(return_value={'ok':True})
        ns = dict(Request=object,form=form,bridge=bridge,csrf=lambda r:'token',
                  signed_in=lambda r:True,hmac=__import__('hmac'),subprocess=__import__('subprocess'),
                  PlainTextResponse=Mock(), RedirectResponse=Mock())
        exec(compile(ast.Module(body=[node],type_ignores=[]),'app.py','exec'),ns)
        asyncio.run(ns['action'](req))
        bridge.assert_not_called()
        fields.update(socks_confirm='abc',csrf='wrong')
        asyncio.run(ns['action'](req))
        bridge.assert_not_called()
        fields.update(csrf='token')
        asyncio.run(ns['action'](req))
        bridge.assert_called_once_with('set_socks_password','abc')
        self.assertNotIn('abc',json.dumps(req.session))


if __name__ == '__main__':
    unittest.main()
