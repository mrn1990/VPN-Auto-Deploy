"""VPN Control credentials. Only the derived verifier is persisted."""
import argparse
import getpass
import hashlib
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
import warnings


def prompt():
    if not sys.stdin.isatty():
        raise SystemExit('Use an interactive terminal to choose the VPN Control password.')
    with warnings.catch_warnings():
        warnings.simplefilter('error', getpass.GetPassWarning)
        while True:
            password = getpass.getpass('VPN Control password for admin: ')
            if not password.strip() or len(password.encode('utf-16-le')) > 512:
                print('Enter a nonblank password up to 256 characters.', file=sys.stderr)
                continue
            if password == getpass.getpass('Confirm password: '):
                break
            print('Passwords do not match. Try again.', file=sys.stderr)
    salt = secrets.token_bytes(16)
    return dict(username='admin', salt=salt.hex(), session_key=secrets.token_urlsafe(48),
                password_hash=hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 600000).hex())


def replace_private(path, content):
    with tempfile.NamedTemporaryFile('w', dir=path.parent, delete=False, encoding='utf8') as f:
        f.write(content)
    os.replace(f.name, path)


def configure(cfg, info, reset=False, prepared=False):
    if cfg.exists() != info.exists():
        raise SystemExit('Incomplete panel authentication files. Repair before rerunning.')
    if cfg.exists() and not reset:
        if prepared:
            raise SystemExit('Existing account detected. Refusing to replace it.')
        return
    auth = json.load(sys.stdin) if prepared else prompt()
    if auth['username'] != 'admin' or len(bytes.fromhex(auth['salt'])) != 16 or \
            len(bytes.fromhex(auth['password_hash'])) != 32 or len(auth['session_key']) < 48:
        raise SystemExit('Invalid prepared credentials.')
    replace_private(cfg, json.dumps(auth))
    replace_private(info, 'Username: admin\nPassword: chosen during setup (not stored here)\n')
    print('VPN Control username: admin')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--reset-admin', action='store_true')
    group.add_argument('--prepared', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit('Run as root.')
    configure(Path('/etc/vpn-panel/auth.json'), Path('/root/vpn-panel-credentials.txt'),
              args.reset_admin, args.prepared)
