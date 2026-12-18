"""Synthetic dashboard. Install zxing-cpp to also decode every generated PNG."""
import ast
import base64
import io
from pathlib import Path
import re
import unittest

import jinja2
from PIL import Image
import qrcode
from qrcode.exceptions import DataOverflowError

HERE = Path(__file__).parent / 'panel'
source = ast.parse((HERE/'app.py').read_text(encoding='utf8'))
fn = next(node for node in source.body if isinstance(node, ast.FunctionDef)
          and node.name == 'connection_qr')
exec(compile(ast.Module(body=[fn],type_ignores=[]),'app.py','exec'))
env = jinja2.Environment(loader=jinja2.FileSystemLoader(HERE), autoescape=True)
env.filters['connection_qr'] = connection_qr


class QRTest(unittest.TestCase):
    def test_connections(self):
        outlines = [dict(name=f'{i:02}',id=i,url=f'ss://YWVzLTI1Ni1nY206ZXhhbXBsZQ@192.0.2.1:50444/?outline=1#{i:02}') for i in range(1,8)]
        clients = [dict(name=f'{i:02}',enabled=True,url=f'vless://00000000-0000-4000-8000-00000000000{i}@192.0.2.1:443?security=reality&type=tcp&flow=xtls-rprx-vision&pbk=example&spx=%2F&sni=example.org#{i:02}') for i in range(1,10)]
        page = env.get_template('panel.html').render(page='dashboard',csrf='sample',
            d=dict(outline_clients=outlines,v2ray_clients=clients,errors={},health={},socks={},xui={}))
        images = re.findall(r'data-qr="([^"]+)"',page)
        self.assertEqual(len(images),16)
        self.assertEqual(page.count('id="qr-view"'),1)
        self.assertEqual(page.count('Copy access key'),7)
        self.assertEqual(page.count('Copy configuration'),9)
        try:
            import zxingcpp
        except ImportError:
            zxingcpp = None
        for client, png in zip(outlines+clients,images):
            image = Image.open(io.BytesIO(base64.b64decode(png)))
            self.assertEqual(image.format,'PNG')
            if zxingcpp:
                self.assertEqual(zxingcpp.read_barcode(image.convert('L')).text,client['url'])

    def test_fallback(self):
        self.assertEqual(connection_qr(''), '')
        self.assertEqual(connection_qr('ss://'+'a'*3000), '')
        self.assertEqual(connection_qr('https://example.org'), '')


if __name__ == '__main__':
    unittest.main()
