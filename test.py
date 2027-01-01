import sys, tempfile, pathlib, os, secrets, hashlib, json, asyncio, re
from unittest.mock import patch
from starlette.requests import Request
from urllib.parse import urlencode
root=pathlib.Path('panel').resolve()
with tempfile.TemporaryDirectory() as d:
    p=pathlib.Path(d)
    src=(root/'app.py').read_text().replace('/var/lib/vpn-panel',d).replace('/etc/vpn-panel',d).replace('/opt/vpn-panel',str(root))
    (p/'auth.json').write_text(json.dumps(dict(username='test',salt='abcd',session_key=secrets.token_hex(),password_hash=hashlib.pbkdf2_hmac('sha256',b'test',bytes.fromhex('abcd'),600000).hex())))
    ns={}
    exec(compile(src,'app.py','exec'),ns)
    xui={'XUI_PANEL_PORT':'60148','XUI_WEB_BASE_PATH':'/abc123/'}
    assert ns['xui_panel_link'](xui)==('http://127.0.0.1:60148/abc123/',False)
    assert ns['xui_panel_link'](xui,'1.1.1.1')==('https://1.1.1.1:8444/abc123/',True)
    assert ns['xui_panel_link'](xui,'127.0.0.1')[1] is False
    assert ns['xui_panel_link'](dict(xui,XUI_WEB_BASE_PATH='../bad'))==('',False)
    session={}
    def req(**kw):
        async def recv():return dict(type='http.request',body=urlencode(dict(csrf=session.get('csrf',''),password='test',username='test',**kw)).encode())
        return Request(dict(type='http',session=session,headers=[(b'content-type',b'application/x-www-form-urlencoded')]),recv)
    def post(name,**kw):return asyncio.run(ns[name](req(**kw)))
    ns['csrf'](req())
    assert post('login').status_code==303
    previous=session.copy()
    assert b'data:image/png' in post('security',op='start').body
    secret=next(iter(ns['pending'].values()))[0]
    otp=ns['pyotp'].TOTP(secret)
    with patch('time.time',return_value=1800000000):
        post('security',op='enable',code='bad')
        assert not ns['state']['secret']
        post('security',op='enable',code=otp.at(1800000000))
        assert ns['state']['secret']==secret and previous['auth']!=session['auth']
        session.clear()
        ns['csrf'](req())
        assert post('login').status_code!=303 and post('login',code=otp.at(1800000000)).status_code!=303
    with patch('time.time',return_value=1800000030):
        assert post('login',code=otp.at(1800000030)).status_code==303
    with patch('time.time',return_value=1800000060):
        post('security',op='disable',code=otp.at(1800000060))
        assert not ns['state']['secret']
    print('TEST_OK')
