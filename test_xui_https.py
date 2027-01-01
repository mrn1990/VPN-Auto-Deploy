"""Offline tests for the separate TLS proxy and its configuration guards."""
import unittest
import xui_https as proxy


class ProxyTests(unittest.TestCase):
    def test_public_ip(self):
        self.assertEqual(proxy.public_ip('1.1.1.1'), '1.1.1.1')
        for ip in ('127.0.0.1', '10.0.0.1', '192.0.2.1', '224.0.0.1'):
            with self.assertRaises(RuntimeError):
                proxy.public_ip(ip)

    def test_upstream(self):
        self.assertEqual(proxy.parse_upstream('XUI_PANEL_PORT=60148\nXUI_WEB_BASE_PATH=/abc123/'), (60148, 'abc123'))
        for path in ('../bad', 'abc;bad', '/', 'a b'):
            with self.assertRaises(RuntimeError):
                proxy.parse_upstream('XUI_PANEL_PORT=60148\nXUI_WEB_BASE_PATH=' + path)
        with self.assertRaises(RuntimeError):
            proxy.parse_upstream('XUI_PANEL_PORT=8444\nXUI_WEB_BASE_PATH=/abc/')

    def test_loopback(self):
        good = 'LISTEN 0 4096 127.0.0.1:60148 0.0.0.0:*'
        proxy.validate_loopback(good, 60148)
        with self.assertRaises(RuntimeError):
            proxy.validate_loopback(good + '\nLISTEN 0 4096 0.0.0.0:60148 0.0.0.0:*', 60148)
        with self.assertRaises(RuntimeError):
            proxy.validate_loopback('', 60148)

    def test_config(self):
        config = proxy.nginx_config('1.1.1.1', 60148, 'abc123')
        self.assertIn('listen 0.0.0.0:8444 ssl;', config)
        self.assertIn('location ^~ /abc123/', config)
        self.assertIn('proxy_pass http://127.0.0.1:60148;', config)
        self.assertIn('proxy_cookie_flags 3x-ui secure httponly samesite=strict;', config)
        self.assertIn('proxy_set_header Cookie $xui_cookie;', config)
        self.assertIn('location / { return 404; }', config)
        self.assertIn('proxy_set_header Upgrade $http_upgrade;', config)
        self.assertIn('PartOf=vpn-control-tls.service', proxy.service_config('/cert', '/key'))


if __name__ == '__main__':
    unittest.main()
