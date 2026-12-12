#!/usr/bin/env python3
"""Local operator CLI; never sends private keys or decrypted values to Cloudflare."""

import argparse
import base64
import json
import hashlib
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import time
from urllib import parse, request

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = Path('/root/.local/share/kevins-vault')
KEY = ROOT / 'private.pem'
SECRETS = ROOT / 'secrets'
API = 'https://api.cloudflare.com/client/v4'
CLAIM = 'https://kevins-vault.accrepo.com/api/claim/'
ID = re.compile(r'[a-z][a-z0-9_-]*(?:/[a-z][a-z0-9_-]*){0,3}', re.ASCII)
RECEIPT = re.compile(r'[A-Za-z0-9_-]{43}', re.ASCII)


class VaultError(Exception):
    pass


def url64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def decode64(value, size):
    if not isinstance(value, str):
        raise VaultError('Invalid encrypted envelope')
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, base64.binascii.Error):
        raise VaultError('Invalid encrypted envelope') from None
    valid_size = len(raw) == size if isinstance(size, int) else size[0] <= len(raw) <= size[1]
    if not valid_size:
        raise VaultError('Invalid encrypted envelope')
    if base64.b64encode(raw).decode('ascii') != value:
        raise VaultError('Invalid encrypted envelope')
    return raw


def http_json(url, token=None, payload=None):
    headers = {'Accept': 'application/json', 'User-Agent': 'kevins-vault-cli/1.0'}
    if token:
        headers['Authorization'] = 'Bearer ' + token
    data = None
    if payload is not None:
        data = json.dumps(payload).encode('utf-8')
        headers['Content-Type'] = 'application/json'
    req = request.Request(url, data=data, headers=headers)
    try:
        with request.urlopen(req, timeout=20) as resp:
            body = resp.read(2_000_001)
            if len(body) > 2_000_000:
                raise VaultError('Server response too large')
            return json.loads(body)
    except (OSError, ValueError):
        raise VaultError('Remote request failed') from None


class D1:
    def __init__(self):
        self.token = os.environ.get('CLOUDFLARE_API_TOKEN')
        account = os.environ.get('CLOUDFLARE_ACCOUNT_ID')
        if not self.token or not account or not re.fullmatch(r'[a-fA-F0-9]{32}', account):
            raise VaultError('Set CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID')
        self.base = f'{API}/accounts/{account}/d1/database'
        # List by name; do not rely on a hard-coded database UUID. Follow pagination.
        page = 1
        found = []
        while True:
            response = http_json(self.base + '?' + parse.urlencode({'name': 'kevins-vault', 'page': page, 'per_page': 100}), self.token)
            if response.get('success') is not True or not isinstance(response.get('result'), list):
                raise VaultError('Unable to list D1 databases')
            found.extend(db.get('uuid') for db in response['result'] if isinstance(db, dict) and db.get('name') == 'kevins-vault')
            info = response.get('result_info') or {}
            if not isinstance(info, dict) or page >= info.get('total_pages', 1):
                break
            page += 1
        if len(found) != 1 or not isinstance(found[0], str) or not re.fullmatch(r'[a-fA-F0-9-]{36}', found[0]):
            raise VaultError('Expected exactly one kevins-vault D1 database')
        self.query_url = self.base + '/' + found[0] + '/query'

    def query(self, sql, params=()):
        response = http_json(self.query_url, self.token, {'sql': sql, 'params': list(params)})
        if response.get('success') is not True or not isinstance(response.get('result'), list) or len(response['result']) != 1:
            raise VaultError('D1 query failed')
        result = response['result'][0]
        if not isinstance(result, dict) or result.get('success') is not True or not isinstance(result.get('results'), list):
            raise VaultError('D1 query failed')
        return result


def count(db, now):
    rows = db.query('SELECT count(*) AS n FROM submissions WHERE expires_at > ?', (now,))['results']
    if len(rows) != 1 or not isinstance(rows[0].get('n'), int):
        raise VaultError('Invalid D1 response')
    return rows[0]['n']


def state(db):
    rows = db.query('SELECT active_until FROM vault_state WHERE id = 1')['results']
    if len(rows) != 1 or not isinstance(rows[0].get('active_until'), int):
        raise VaultError('Vault state missing; apply migration first')
    return rows[0]['active_until']


def changes(result):
    n = result.get('meta', {}).get('changes')
    if not isinstance(n, int):
        raise VaultError('D1 write result missing')
    return n


def secure_dir(path):
    # Reject symlinked or non-owned directories, including ancestors of the secret.
    if path == path.parent:
        return
    secure_dir(path.parent)
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        pass
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
        raise VaultError('Unsafe local directory')
    if path == ROOT or ROOT in path.parents:
        path.chmod(0o700)


def atomic_file(path, data, action):
    secure_dir(path.parent)
    name = None
    try:
        fd, name = tempfile.mkstemp(prefix='.vault-', dir=path.parent)
        with os.fdopen(fd, 'wb') as file:
            os.fchmod(file.fileno(), 0o600)
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        if action == 'add':
            # Hard-link fails atomically if the destination exists, including a dangling symlink.
            os.link(name, path, follow_symlinks=False)
            os.unlink(name)
        else:
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
                raise VaultError('Unsafe existing file')
            os.replace(name, path)
    finally:
        if name and os.path.exists(name):
            os.unlink(name)


def open_vault(db):
    now = int(time.time())
    if state(db) > now or count(db, now):
        raise VaultError('Vault active or unclaimed submissions remain')
    private = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    numbers = private.public_key().public_numbers()
    def integer64(n):
        return url64(n.to_bytes((n.bit_length() + 7) // 8, 'big'))
    jwk = json.dumps({'kty': 'RSA', 'n': integer64(numbers.n), 'e': integer64(numbers.e), 'alg': 'RSA-OAEP-256', 'ext': True, 'key_ops': ['encrypt']}, separators=(',', ':'))
    pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    # Stage the key before publication; keep the old key untouched on rejected opens.
    secure_dir(ROOT)
    fd, staged = tempfile.mkstemp(prefix='.private-', dir=ROOT)
    try:
        with os.fdopen(fd, 'wb') as file:
            os.fchmod(file.fileno(), 0o600)
            file.write(pem)
            file.flush()
            os.fsync(file.fileno())
        result = db.query('''UPDATE vault_state SET public_jwk = ?, session_id = ?, active_until = ?
            WHERE id = 1 AND active_until <= unixepoch()
            AND NOT EXISTS (SELECT 1 FROM submissions WHERE expires_at > unixepoch())''',
                          (jwk, url64(os.urandom(32)), now + 1800))
        if changes(result) != 1:
            raise VaultError('Vault active or unclaimed submissions remain')
        os.replace(staged, KEY)
    finally:
        if os.path.exists(staged):
            os.unlink(staged)
    print('Vault open for 30 minutes.')


def validate_name(name):
    if len(name) > 100 or not ID.fullmatch(name) or name != name.lower():
        raise VaultError('Invalid normalized name')
    return SECRETS / (name + '.secret')


def check_target(name, action, approved=False):
    path = validate_name(name)
    secure_dir(path.parent)
    try:
        info = path.lstat()
    except FileNotFoundError:
        info = None
    if action == 'add' and info is not None:
        raise VaultError('Destination already exists')
    if action == 'modify' and (not approved or info is None or not stat.S_ISREG(info.st_mode)
                               or info.st_uid != os.getuid() or info.st_nlink != 1):
        raise VaultError('Modification requires confirmed regular existing file')
    return path


def issue(db, name, action, reissue=False, approved=False):
    check_target(name, action, approved)
    if action not in ('add', 'modify'):
        raise VaultError('Invalid action')
    now = int(time.time())
    rows = db.query('SELECT session_id, active_until FROM vault_state WHERE id = 1')['results']
    if len(rows) != 1 or not rows[0].get('session_id') or rows[0]['active_until'] <= now:
        raise VaultError('Vault inactive')
    session = rows[0]['session_id']
    if reissue:
        db.query('UPDATE authorizations SET revoked = 1 WHERE session_id = ? AND name = ? AND action = ? AND consumed = 0', (session, name, action))
    code = url64(os.urandom(32))
    digest = hashlib.sha256(code.encode('ascii')).hexdigest()
    result = db.query('''INSERT INTO authorizations (id, session_id, name, action, digest, expires_at)
        SELECT ?, ?, ?, ?, ?, ? WHERE EXISTS
        (SELECT 1 FROM vault_state WHERE id = 1 AND session_id = ? AND active_until > unixepoch())
        AND NOT EXISTS (SELECT 1 FROM authorizations WHERE session_id = ? AND name = ? AND action = ?
          AND revoked = 0 AND consumed = 0 AND expires_at > unixepoch())''',
        (url64(os.urandom(32)), session, name, action, digest, min(now + 300, rows[0]['active_until']),
         session, session, name, action))
    if changes(result) != 1:
        raise VaultError('Authorization already pending or vault closed')
    print('Authorization for ' + name + ' (' + action + '); expires within 5 minutes: ' + code)
    print('Deliver the code only in the trusted user conversation; do not log it.')


def claim(receipt, name, action, approved=False):
    # Check local intent and existence before consuming the remote receipt.
    path = check_target(name, action, approved)
    if not RECEIPT.fullmatch(receipt):
        raise VaultError('Invalid receipt')
    try:
        decoded = base64.urlsafe_b64decode(receipt + '=')
    except ValueError:
        raise VaultError('Invalid receipt') from None
    if len(decoded) != 32 or url64(decoded) != receipt:
        raise VaultError('Invalid receipt')
    # This endpoint consumes the receipt once, even if subsequent local processing fails.
    envelope = http_json(CLAIM + receipt)
    if not isinstance(envelope, dict) or envelope.get('name') != name or envelope.get('action') != action:
        raise VaultError('Authorization binding mismatch')
    wrapped = decode64(envelope.get('wrappedKey'), 384)
    iv = decode64(envelope.get('iv'), 12)
    ciphertext = decode64(envelope.get('ciphertext'), (16, 8208))
    private = serialization.load_pem_private_key(KEY.read_bytes(), password=None)
    aes_key = private.decrypt(wrapped, padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    if len(aes_key) != 32:
        raise VaultError('Invalid encrypted envelope')
    plaintext = AESGCM(aes_key).decrypt(iv, ciphertext, None)
    data = json.loads(plaintext.decode('utf-8'))
    if not isinstance(data, dict) or set(data) != {'id', 'value', 'action', 'sessionId'} or not all(isinstance(v, str) for v in data.values()):
        raise VaultError('Invalid decrypted credential')
    if data['id'] != name or data['action'] != action or data['sessionId'] != envelope.get('sessionId'):
        raise VaultError('Encrypted binding mismatch')
    check_target(name, action, approved)
    atomic_file(path, data['value'].encode('utf-8'), action)
    print('Saved ' + name + ' (' + action + ').')


def close_vault(db):
    result = db.query('''UPDATE vault_state SET active_until = 0, public_jwk = NULL, session_id = NULL
        WHERE id = 1 AND NOT EXISTS (SELECT 1 FROM submissions WHERE expires_at > unixepoch())''')
    if changes(result) != 1:
        raise VaultError('Unclaimed submissions remain; claim them before closing')
    KEY.unlink(missing_ok=True)
    print('Vault closed. Saved secrets retained.')


def main():
    parser = argparse.ArgumentParser(description='Local Kevin\'s Vault operator')
    subs = parser.add_subparsers(dest='command', required=True)
    for command in ('open', 'close', 'status'):
        subs.add_parser(command)
    for command in ('issue', 'reissue'):
        p = subs.add_parser(command)
        p.add_argument('name')
        p.add_argument('action', choices=('add', 'modify'))
        p.add_argument('--approve-existing', action='store_true', help='Explicit user approval to modify this existing item')
    p = subs.add_parser('claim')
    p.add_argument('receipt')
    p.add_argument('name')
    p.add_argument('action', choices=('add', 'modify'))
    p.add_argument('--approve-existing', action='store_true')
    args = parser.parse_args()
    try:
        if args.command == 'claim':
            claim(args.receipt, args.name, args.action, args.approve_existing)
        else:
            db = D1()
            if args.command in ('issue', 'reissue'):
                issue(db, args.name, args.action, args.command == 'reissue', args.approve_existing)
            elif args.command == 'open':
                open_vault(db)
            elif args.command == 'close':
                close_vault(db)
            else:
                now = int(time.time())
                until = state(db)
                print(f'Vault: {"active" if until > now else "disabled"}; unclaimed nonexpired: {count(db, now)}; private key: {"present" if KEY.exists() else "absent"}')
    except Exception:
        # Do not include exception text: remote responses and decrypt errors can contain secrets.
        print('Vault operation failed. Check configuration, connectivity, state and local permissions.', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
