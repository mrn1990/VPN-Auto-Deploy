"""Offline installer tests. No network, server, secrets or root access needed."""
import json
from pathlib import Path
import runpy
import sys
import unittest
from unittest.mock import patch, Mock, MagicMock

fresh = runpy.run_path(str(Path(__file__).with_name('fresh.py')))['main'].__globals__


class FreshTests(unittest.TestCase):
    def test_inventory(self):
        obj = fresh['inbound']('private','public')
        records = json.loads(obj['settings'])['clients']
        self.assertEqual(len(records),9)
        self.assertEqual(len({r['id'] for r in records}),9)
        self.assertEqual([r['email'] for r in records],[f'{i:02}' for i in range(1,10)])
        self.assertEqual(obj['port'],443)
        stream = json.loads(obj['streamSettings'])
        self.assertEqual(stream['realitySettings']['settings']['publicKey'],'public')
        self.assertEqual(stream['security'],'reality')
        self.assertNotEqual(obj,fresh['inbound']('private','public'))

    def test_dante(self):
        text = fresh['dante_config']('ens3')
        self.assertIn('socksmethod: username',text)
        self.assertIn('user: mrn',text)
        self.assertRaises(SystemExit,fresh['dante_config'],'eth0\nunsafe')

    def test_unsafe_targets(self):
        for addr in ('127.0.0.1','10.0.0.1','192.0.2.1','0.0.0.0'):
            self.assertRaises(SystemExit,fresh['preflight'],addr,True)

    def test_existing_install(self):
        osmock = Mock()
        osmock.geteuid.return_value = 0
        osmock.path.lexists.side_effect = lambda name: name == '/opt/outline'
        platform = Mock()
        platform.freedesktop_os_release.return_value = dict(ID='ubuntu',VERSION_ID='24.04')
        with patch.dict(fresh,os=osmock,platform=platform,run=Mock(return_value='amd64'),
                        sys=Mock(platform='linux'),Path=Mock()):
            with self.assertRaisesRegex(SystemExit,'Existing installation'):
                fresh['preflight']('1.1.1.1',True)

    def test_credential_counts(self):
        snap = dict(errors={},outline_clients=[dict(url=f'ss://{i}') for i in range(7)],
                    v2ray_clients=[dict(url=f'vless://{i}') for i in range(9)])
        fresh['verify_snapshot'](snap)
        snap['outline_clients'][1]=snap['outline_clients'][0]
        self.assertRaises(SystemExit,fresh['verify_snapshot'],snap)
        snap['errors']['outline']='failed'
        self.assertRaises(SystemExit,fresh['verify_snapshot'],snap)

    def test_both_install_modes(self):
        for mode in ('--agree-tos','--local-only'):
            calls=[]
            def fake_run(*cmd,**kwargs):
                if 'snapshot' in kwargs.get('data',''):
                    return json.dumps({'outline_clients':[{'url':f'ss://{i}'} for i in range(7)],
                                       'v2ray_clients':[{'url':f'vless://{i}'} for i in range(9)]})
                return ''
            mocks={k:Mock(side_effect=lambda *a,key=k: calls.append(key)) for k in
                   ('prepare','configure_outline','configure_xui','configure_socks','certify')}
            with patch.dict(fresh,**mocks,preflight=Mock(return_value='amd64'),
                            os=Mock(),ask_admin=Mock(return_value={}),run=fake_run), \
                 patch.object(sys,'argv',['fresh.py','1.1.1.1',mode]):
                tmp=MagicMock()
                tmp.TemporaryDirectory.return_value.__enter__.return_value='mock'
                fresh['tempfile']=tmp
                fresh['main']()
            expected=['prepare','configure_outline','configure_xui','configure_socks']
            if mode=='--agree-tos':
                expected.append('certify')
            self.assertEqual(calls,expected)

    def test_check_does_not_install(self):
        prepare = Mock()
        with patch.dict(fresh,preflight=Mock(return_value='amd64'),prepare=prepare), \
             patch.object(sys,'argv',['fresh.py','1.1.1.1','--check','--local-only']):
            fresh['main']()
            prepare.assert_not_called()


if __name__ == '__main__':
    unittest.main()
