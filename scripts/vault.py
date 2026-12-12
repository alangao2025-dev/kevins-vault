#!/usr/bin/env python3
"""Local vault CLI; never sends private keys or decrypted values to Cloudflare.

V2 stage 1 commands: run, list, delete, allow, allowlist, audit, gc; stage 2:
request, status REQUEST_ID, wait, cancel, resume (+ hidden _poll claimer) — see
docs/保险箱工具方案-V2.md. Legacy commands open/close/status (no argument)/issue/
reissue/claim are kept unchanged until stage 3."""

import argparse
import base64
import binascii
import datetime
import errno
import fcntl
import json
import hashlib
import os
from pathlib import Path
import re
import secrets as pysecrets
import selectors
import shutil
import sqlite3
import signal
import stat
import subprocess
import sys
import tempfile
import time
from urllib import parse, request

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DEFAULT_ROOT = Path('/root/.local/share/kevins-vault')
# VAULT_HOME overrides the data directory (tests use a temporary directory).
ROOT = Path(os.environ.get('VAULT_HOME') or DEFAULT_ROOT).absolute()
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


# ---------------------------------------------------------------------------
# V2 stage 1 (docs/保险箱工具方案-V2.md §2, §3, §5, §10.1): local storage,
# run-on-behalf and management commands. Nothing here ever prints, logs or
# audits a credential value; values only reach the child process of `run`
# (environment or a private temp file) and are redacted from its output.
# ---------------------------------------------------------------------------

NAME = re.compile(r'[a-z][a-z0-9_-]*(?:/[a-z][a-z0-9_-]*){1,3}', re.ASCII)
FIELD = re.compile(r'[a-z][a-z0-9_-]{0,31}', re.ASCII)
ENV_VAR = re.compile(r'[A-Za-z_][A-Za-z0-9_]*', re.ASCII)
CMD_NAME = re.compile(r'[A-Za-z0-9._+-]{1,64}', re.ASCII)
PREFIX = re.compile(r'[a-z0-9_/-]{0,100}', re.ASCII)
MAX_NAME = 100
MAX_FIELDS = 10
MAX_VALUE = 8192
MAX_TOTAL = 32768
MAX_ITEM_FILE = 256 * 1024
SHORT_VALUE = 6
MULTILINE_MIN = 8
RUN_PREFIX = 'kevins-vault-run-'
SHM = Path('/dev/shm')
GC_AGE = 3600
# Operator variables loaded by run.sh must never reach the child of `vault run`.
STRIP_ENV_PREFIXES = ('CLOUDFLARE_',)
STRIP_ENV = frozenset({'KEVINS_VAULT_CONFIG'})
V2_COMMANDS = ('run', 'list', 'delete', 'allow', 'allowlist', 'audit', 'gc',
               'request', 'status', 'wait', 'cancel', 'resume')
LEGACY_COMMANDS = ('open', 'close', 'status', 'issue', 'reissue', 'claim')

EXIT_CODES = {
    'BAD_ARGS': 2, 'BAD_NAME': 2, 'BAD_FIELD': 2, 'BAD_VALUE': 2, 'REASON_REQUIRED': 2,
    'NOT_FOUND': 3, 'FIELD_REQUIRED': 3, 'FIELD_NOT_FOUND': 3,
    'ALREADY_EXISTS': 4, 'REQUEST_IN_PROGRESS': 4, 'CONFLICT': 4,
    'EXPIRED': 5, 'CANCELLED': 5, 'LOCKED': 5, 'ALREADY_FINISHED': 5, 'WAIT_TIMEOUT': 5,
    'CMD_NOT_ALLOWED': 6,
    'NETWORK': 7,
    'CORRUPT': 8, 'WRITE': 8, 'INTERNAL': 8, 'DECRYPT': 8, 'BINDING': 8, 'FIELDS_MISMATCH': 8, 'UNKNOWN': 8,
    'COMMAND_NOT_EXECUTABLE': 126, 'COMMAND_NOT_FOUND': 127,
}


class CliError(VaultError):
    """Error with a stable code; message and extras must never contain values."""

    def __init__(self, code, message, **extra):
        super().__init__(message)
        self.code = code
        self.message = message
        self.extra = extra
        self.exit_code = EXIT_CODES.get(code, 8)

    def payload(self):
        out = {'ok': False, 'error': self.code}
        out.update(self.extra)
        out['message'] = self.message
        return out


class _Interrupted(BaseException):
    def __init__(self, signum):
        super().__init__(signum)
        self.signum = signum


def emit(obj):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False, separators=(',', ':')) + '\n')
    sys.stdout.flush()


def now_iso():
    return datetime.datetime.now().astimezone().isoformat(timespec='seconds')


def session_id():
    for key in ('PI_SESSION_ID', 'VAULT_SESSION', 'SESSION_ID'):
        value = os.environ.get(key)
        if value:
            return value[:64]
    return 'unknown'


# --- names, fields, references ---------------------------------------------

def check_name(name):
    if not isinstance(name, str) or len(name) > MAX_NAME or not NAME.fullmatch(name):
        raise CliError('BAD_NAME', '名称须为 2–4 段，每段小写字母开头，只含小写字母、数字、_、-，总长不超过 100，如 mail/163')
    return name


def check_field(field):
    if not isinstance(field, str) or not FIELD.fullmatch(field):
        raise CliError('BAD_FIELD', '字段名须小写字母开头，只含小写字母、数字、_、-，长度不超过 32')
    return field


def check_field_names(names):
    """Validate a declared multi-field set (also used by phase-2 `request --field`)."""
    names = list(names)
    for field in names:
        check_field(field)
    if len(set(names)) != len(names):
        raise CliError('BAD_FIELD', '字段名不能重复')
    if len(names) < 2:
        raise CliError('BAD_FIELD', '多字段凭据至少要 2 个字段；只有 1 个值时请用单值凭据')
    if len(names) > MAX_FIELDS:
        raise CliError('BAD_FIELD', '一项凭据最多 10 个字段')
    return names


def parse_ref(ref):
    """`名称` or `名称:字段` -> (name, field or None)."""
    if not isinstance(ref, str):
        raise CliError('BAD_ARGS', '引用须为 名称 或 名称:字段')
    name, sep, field = ref.partition(':')
    check_name(name)
    if sep:
        check_field(field)
        return name, field
    return name, None


def ref_label(name, field):
    return name + ':' + field if field else name


# --- paths and low-level file helpers ---------------------------------------

def item_path(name):
    return ROOT / 'secrets' / (check_name(name) + '.json')


def meta_path(name):
    return ROOT / 'secrets' / '.meta' / (check_name(name) + '.json')


def config_path():
    return ROOT / 'config.json'


def audit_path():
    return ROOT / 'audit.jsonl'


def _fsync_dir(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        return
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _exists(path):
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def _read_private(path, limit):
    """Read an owner-only regular file without following symlinks."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            raise VaultError('Unsafe file')
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise VaultError('File too large')
            chunks.append(chunk)
        return b''.join(chunks)
    finally:
        os.close(fd)


def _write_json_atomic(path, obj):
    """Replace (or create) a small non-secret JSON file atomically, mode 600."""
    secure_dir(path.parent)
    data = (json.dumps(obj, ensure_ascii=False, separators=(',', ':')) + '\n').encode('utf-8')
    fd, name = tempfile.mkstemp(prefix='.vault-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as file:
            os.fchmod(file.fileno(), 0o600)
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        os.replace(name, path)
        name = None
        _fsync_dir(path.parent)
    finally:
        if name and os.path.exists(name):
            os.unlink(name)


class _Lock:
    """Exclusive flock per name (locks/ is 700, lock files 600)."""

    def __init__(self, key):
        self.key = key
        self.fd = None

    def __enter__(self):
        directory = ROOT / 'locks'
        secure_dir(directory)
        path = directory / (hashlib.sha256(self.key.encode('utf-8')).hexdigest()[:40] + '.lock')
        self.fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        os.fchmod(self.fd, 0o600)
        fcntl.flock(self.fd, fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        try:
            fcntl.flock(self.fd, fcntl.LOCK_UN)
        finally:
            os.close(self.fd)
        return False


# --- item validation ---------------------------------------------------------

def _check_value(value, total):
    if not isinstance(value, str) or value == '' or '\x00' in value:
        raise CliError('BAD_VALUE', '值必须是非空文本')
    try:
        size = len(value.encode('utf-8'))
    except UnicodeEncodeError:
        raise CliError('BAD_VALUE', '值必须是有效的 UTF-8 文本') from None
    if size > MAX_VALUE:
        raise CliError('BAD_VALUE', '每个值不能超过 8192 字节')
    if total + size > MAX_TOTAL:
        raise CliError('BAD_VALUE', '一项凭据的值合计不能超过 32768 字节')
    return total + size


def normalize_item(item):
    """Accept {'value': str} or {'fields': dict | [(field, value), ...]} -> stored form."""
    if isinstance(item, str):
        item = {'value': item}
    if not isinstance(item, dict):
        raise CliError('BAD_VALUE', '凭据须为单值或字段集合')
    if 'value' in item and 'fields' not in item:
        _check_value(item['value'], 0)
        return {'version': 1, 'type': 'single', 'value': item['value']}
    if 'fields' in item and 'value' not in item:
        raw = item['fields']
        pairs = list(raw.items()) if isinstance(raw, dict) else list(raw) if isinstance(raw, (list, tuple)) else None
        if pairs is None or not all(isinstance(p, (list, tuple)) and len(p) == 2 for p in pairs):
            raise CliError('BAD_FIELD', '字段集合格式不正确')
        names = check_field_names([p[0] for p in pairs])
        total = 0
        for _, value in pairs:
            total = _check_value(value, total)
        return {'version': 1, 'type': 'fields', 'fields': {k: v for k, v in pairs}, '_order': names}
    raise CliError('BAD_VALUE', '凭据须为单值（value）或多字段（fields）之一')


def _validate_stored(data):
    """Validate a decoded item file; any problem means CORRUPT."""
    try:
        if not isinstance(data, dict) or data.get('version') != 1:
            raise ValueError
        if data.get('type') == 'single' and set(data) == {'version', 'type', 'value'}:
            _check_value(data['value'], 0)
            return data
        if data.get('type') == 'fields' and set(data) == {'version', 'type', 'fields'} and isinstance(data['fields'], dict):
            check_field_names(list(data['fields']))
            total = 0
            for value in data['fields'].values():
                total = _check_value(value, total)
            return data
    except CliError:
        pass
    raise ValueError


def item_field_names(data):
    return list(data['fields']) if data['type'] == 'fields' else None


def item_values(name, data):
    """[(label, value)] for every value of the item."""
    if data['type'] == 'single':
        return [(name, data['value'])]
    return [(ref_label(name, f), v) for f, v in data['fields'].items()]


# --- storage layer -----------------------------------------------------------

def read_meta(name):
    path = meta_path(name)
    try:
        meta = json.loads(_read_private(path, 65536).decode('utf-8'))
    except FileNotFoundError:
        return None
    except (OSError, ValueError, VaultError):
        return {'name': name, 'corrupt': True}
    return meta if isinstance(meta, dict) else {'name': name, 'corrupt': True}


def read_item(name):
    """Return the stored item dict. Never put its values in errors or output."""
    path = item_path(name)
    try:
        raw = _read_private(path, MAX_ITEM_FILE)
    except FileNotFoundError:
        raise CliError('NOT_FOUND', f'没有名为 {name} 的凭据，可用 vault request 发起录入') from None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise CliError('CORRUPT', f'{name} 的凭据文件不安全（符号链接），建议删除后重录') from None
        raise CliError('CORRUPT', f'{name} 的凭据文件无法读取') from None
    except VaultError:
        raise CliError('CORRUPT', f'{name} 的凭据文件不安全或过大，建议删除后重录') from None
    try:
        return _validate_stored(json.loads(raw.decode('utf-8')))
    except (ValueError, UnicodeDecodeError):
        raise CliError('CORRUPT', f'{name} 的凭据文件已损坏，建议删除后重录') from None
    finally:
        raw = None


def write_item(name, item, action, purpose=None, source=None):
    """Only write path for values (phase-2 claimer uses it; no CLI command does).

    action 'add': no-clobber (hard link); 'replace': whole-item atomic rename,
    every field replaced together, allow_cmds kept. Replace of a missing item is
    an add with note REPLACE_TARGET_MISSING.
    """
    check_name(name)
    if action not in ('add', 'replace'):
        raise CliError('BAD_ARGS', 'action 只能是 add 或 replace')
    if purpose is not None and (not isinstance(purpose, str) or len(purpose) > 200):
        raise CliError('BAD_ARGS', '用途不能超过 200 字')
    if source is not None and (not isinstance(source, str) or len(source) > 64):
        raise CliError('BAD_ARGS', '来源格式不正确')
    data = normalize_item(item)
    order = data.pop('_order', None)
    blob = json.dumps(data, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    data = None
    fields = order if order else None
    kind = 'fields' if fields else 'single'
    path = item_path(name)
    result = {'name': name, 'type': kind, 'fields': fields}
    try:
        with _Lock('item:' + name):
            secure_dir(path.parent)
            exists = _exists(path)
            old_meta = read_meta(name) if exists else None
            allow_cmds = None
            if action == 'add' or not exists:
                if exists:
                    raise CliError('ALREADY_EXISTS', f'{name} 已存在；如需替换请加 --replace，并由用户在页面勾选确认')
                try:
                    atomic_file(path, blob, 'add')
                except FileExistsError:
                    raise CliError('ALREADY_EXISTS', f'{name} 已存在；如需替换请加 --replace，并由用户在页面勾选确认') from None
                result['action'] = 'add'
                if action == 'replace':
                    result['note'] = 'REPLACE_TARGET_MISSING'
            else:
                atomic_file(path, blob, 'modify')
                result['action'] = 'replace'
                if isinstance(old_meta, dict) and not old_meta.get('corrupt'):
                    old_fields = old_meta.get('fields')
                    allow_cmds = old_meta.get('allow_cmds')
                    result['old_fields'] = old_fields
                    if old_fields != fields:
                        result['warning'] = 'FIELDS_CHANGED'
            _fsync_dir(path.parent)
            meta = {'name': name, 'type': kind, 'fields': fields, 'purpose': purpose,
                    'saved_at': now_iso(), 'source': source, 'allow_cmds': allow_cmds}
            _write_json_atomic(meta_path(name), meta)
    except CliError:
        raise
    except VaultError:
        raise CliError('WRITE', f'{name} 写盘失败（目标不安全）') from None
    except OSError:
        raise CliError('WRITE', f'{name} 写盘失败，原有内容未改动') from None
    finally:
        blob = None
    return result


def delete_item(name):
    """Remove the item file and its metadata."""
    path, mpath = item_path(name), meta_path(name)
    with _Lock('item:' + name):
        meta = read_meta(name)
        has_item = _exists(path)
        if not has_item and meta is None:
            raise CliError('NOT_FOUND', f'没有名为 {name} 的凭据')
        kind, fields = None, None
        if isinstance(meta, dict) and not meta.get('corrupt'):
            kind, fields = meta.get('type'), meta.get('fields')
        try:
            if has_item:
                info = path.lstat()
                if stat.S_ISDIR(info.st_mode):
                    raise CliError('CORRUPT', f'{name} 的凭据路径不是文件')
                path.unlink()
                _fsync_dir(path.parent)
            mpath.unlink(missing_ok=True)
            _fsync_dir(mpath.parent)
        except OSError:
            raise CliError('WRITE', f'删除 {name} 失败') from None
    return {'deleted': name, 'type': kind, 'fields': fields}


def update_meta(name, **changes):
    with _Lock('item:' + name):
        meta = read_meta(name)
        if meta is None or not _exists(item_path(name)):
            raise CliError('NOT_FOUND', f'没有名为 {name} 的凭据，可用 vault request 发起录入')
        if meta.get('corrupt'):
            raise CliError('CORRUPT', f'{name} 的元数据已损坏，建议删除后重录')
        meta.update(changes)
        _write_json_atomic(meta_path(name), meta)
        return meta


def iter_meta():
    base = ROOT / 'secrets' / '.meta'
    if not base.is_dir() or base.is_symlink():
        return
    for directory, dirs, files in os.walk(base):
        dirs[:] = sorted(d for d in dirs if not d.startswith('.'))
        for file in sorted(files):
            if not file.endswith('.json') or file.startswith('.'):
                continue
            name = os.path.relpath(os.path.join(directory, file), base)[:-5]
            if len(name) > MAX_NAME or not NAME.fullmatch(name):
                continue
            if not _exists(item_path(name)):
                continue
            yield name, read_meta(name)


def read_config():
    try:
        config = json.loads(_read_private(config_path(), 65536).decode('utf-8'))
        if isinstance(config, dict):
            return config
    except FileNotFoundError:
        pass
    except (OSError, ValueError, VaultError):
        pass
    return {}


def allowlist_state():
    return 'on' if read_config().get('allowlist') == 'on' else 'off'


# --- audit -------------------------------------------------------------------

def audit(event, **fields):
    record = {'ts': now_iso(), 'event': event, 'session': session_id()}
    record.update(fields)
    line = (json.dumps(record, ensure_ascii=False, separators=(',', ':')) + '\n').encode('utf-8')
    secure_dir(ROOT)
    path = audit_path()
    with _Lock('audit'):
        try:
            info = path.lstat()
            stamp = time.localtime(info.st_mtime)
            if (stamp.tm_year, stamp.tm_mon) != time.localtime()[:2]:
                rotated = ROOT / ('audit-%04d-%02d.jsonl' % (stamp.tm_year, stamp.tm_mon))
                if not _exists(rotated):
                    os.rename(path, rotated)
        except FileNotFoundError:
            pass
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, line)
            os.fsync(fd)
        finally:
            os.close(fd)


def redact_text(text, secrets):
    if not secrets or not text:
        return text
    redactor = Redactor(secrets)
    out = redactor.feed(text.encode('utf-8')) + redactor.flush()
    return out.decode('utf-8', 'replace')


def check_reason(reason):
    if not isinstance(reason, str) or not reason.strip():
        raise CliError('REASON_REQUIRED', 'delete/allow/allowlist on|off 必须用 --reason 写明用户的指令')
    if len(reason) > 500:
        raise CliError('BAD_ARGS', '--reason 不能超过 500 字')
    return reason.strip()


# --- redaction ---------------------------------------------------------------

def value_variants(value):
    raw = value.encode('utf-8')
    out = {raw}
    for encoded in (base64.b64encode(raw), base64.urlsafe_b64encode(raw)):
        out.add(encoded)
        out.add(encoded.rstrip(b'='))
    for quoted in (parse.quote(value, safe=''), parse.quote_plus(value, safe='')):
        out.add(quoted.encode('ascii'))
        out.add(re.sub(r'%[0-9A-F]{2}', lambda m: m.group(0).lower(), quoted).encode('ascii'))
    out.add(raw.hex().encode('ascii'))
    out.add(raw.hex().upper().encode('ascii'))
    # JSON string escaping (\uXXXX) is a common accidental encoding too.
    out.add(json.dumps(value)[1:-1].encode('ascii'))
    if '\n' in value:
        for line in value.splitlines():
            line = line.strip('\r')
            if len(line) >= MULTILINE_MIN:
                out.add(line.encode('utf-8'))
    out.discard(b'')
    return out


class Redactor:
    """Streaming replacement of every value and its encodings, longest first.

    Keeps (longest pattern - 1) bytes of tail so a value split across reads is
    still caught; never emits a prefix of a possible match.
    """

    def __init__(self, secrets):
        patterns = {}
        for label, value in sorted(secrets, key=lambda s: -len(s[1])):
            for variant in value_variants(value):
                patterns.setdefault(variant, label)
        self.patterns = sorted(((p, ('[REDACTED:' + l + ']').encode('utf-8')) for p, l in patterns.items()),
                               key=lambda pl: -len(pl[0]))
        self.keep = max((len(p) for p, _ in self.patterns), default=1) - 1
        self.pending = b''
        self.count = 0

    def _scan(self, data):
        taken = bytearray(len(data))
        matches = []
        for pattern, label in self.patterns:
            start = 0
            while True:
                i = data.find(pattern, start)
                if i < 0:
                    break
                j = i + len(pattern)
                if any(taken[i:j]):
                    start = i + 1
                    continue
                taken[i:j] = b'\x01' * len(pattern)
                matches.append((i, j, label))
                start = j
        matches.sort()
        return matches

    def _render(self, data, matches):
        out, pos = [], 0
        for i, j, label in matches:
            out.append(data[pos:i])
            out.append(label)
            pos = j
        out.append(data[pos:])
        self.count += len(matches)
        return b''.join(out)

    def feed(self, chunk):
        if not self.patterns:
            return chunk
        data = self.pending + chunk
        cut = max(0, len(data) - self.keep)
        matches = self._scan(data)
        for i, j, _ in matches:
            if i < cut < j:
                cut = i
        self.pending = data[cut:]
        return self._render(data[:cut], [m for m in matches if m[1] <= cut])

    def flush(self):
        data, self.pending = self.pending, b''
        if not data:
            return b''
        return self._render(data, self._scan(data))


# --- gc ----------------------------------------------------------------------

def _pid_alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def gc(max_age=GC_AGE):
    """Remove leftover run temp dirs (and stale write temps) older than max_age."""
    removed = 0
    now = time.time()
    uid = os.getuid()
    for base in (SHM, ROOT / 'tmp'):
        try:
            entries = list(os.scandir(base))
        except OSError:
            continue
        for entry in entries:
            if not entry.name.startswith(RUN_PREFIX):
                continue
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or now - info.st_mtime <= max_age:
                continue
            owner = entry.name[len(RUN_PREFIX):].split('-', 1)[0]
            if owner.isdigit() and int(owner) != os.getpid() and _pid_alive(int(owner)):
                continue  # a long-running `vault run` still owns it
            shutil.rmtree(entry.path, ignore_errors=True)
            if not os.path.lexists(entry.path):
                removed += 1
    secrets_root = ROOT / 'secrets'
    if secrets_root.is_dir() and not secrets_root.is_symlink():
        for directory, dirs, files in os.walk(secrets_root):
            for file in files:
                if file.startswith('.vault-'):
                    full = os.path.join(directory, file)
                    try:
                        if now - os.lstat(full).st_mtime > max_age:
                            os.unlink(full)
                            removed += 1
                    except OSError:
                        pass
    return removed


# --- argument parsing --------------------------------------------------------

class JsonArgumentParser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        kwargs.setdefault('add_help', False)
        super().__init__(*args, **kwargs)

    def error(self, message):
        raise CliError('BAD_ARGS', '参数错误：' + message)


RUN_USAGE = '用法：vault run [--env 变量=引用]... [--file 变量=引用]... [--timeout 秒] [--max-output 字节] [--json] -- 命令 参数...'


def _parse_run_args(argv):
    if '--' not in argv:
        raise CliError('BAD_ARGS', RUN_USAGE)
    k = argv.index('--')
    parser = JsonArgumentParser(prog='vault run')
    parser.add_argument('--env', action='append', default=[])
    parser.add_argument('--file', action='append', default=[])
    parser.add_argument('--timeout', type=int, default=600)
    parser.add_argument('--max-output', type=int, default=65536)
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args(argv[:k])
    args.command = argv[k + 1:]
    if not args.command or not args.command[0]:
        raise CliError('BAD_ARGS', RUN_USAGE)
    if not 1 <= args.timeout <= 86400:
        raise CliError('BAD_ARGS', '--timeout 须在 1–86400 秒之间')
    if not 1 <= args.max_output <= 64 * 1024 * 1024:
        raise CliError('BAD_ARGS', '--max-output 须在 1–67108864 字节之间')
    bindings, seen = [], set()
    for kind, specs in (('env', args.env), ('file', args.file)):
        for spec in specs:
            var, sep, ref = spec.partition('=')
            if not sep or not ENV_VAR.fullmatch(var):
                raise CliError('BAD_ARGS', f'--{kind} 须写成 变量=引用，变量名只含字母、数字、_')
            if var in seen:
                raise CliError('BAD_ARGS', f'变量 {var} 重复')
            seen.add(var)
            name, field = parse_ref(ref)
            bindings.append((kind, var, name, field))
    args.bindings = bindings
    return args


# --- vault run -----------------------------------------------------------------

def _resolve(bindings, items):
    """Resolve each binding to a value; raise before anything is executed."""
    resolved = []
    for kind, var, name, field in bindings:
        data = items[name]
        if data['type'] == 'fields':
            available = '、'.join(data['fields'])
            if field is None:
                raise CliError('FIELD_REQUIRED', f'{name} 是多字段凭据，请写成 {name}:字段，可用字段：{available}')
            if field not in data['fields']:
                raise CliError('FIELD_NOT_FOUND', f'{name} 没有字段 {field}，可用字段：{available}')
            value = data['fields'][field]
        else:
            if field is not None:
                raise CliError('FIELD_NOT_FOUND', f'{name} 是单值凭据，没有字段 {field}，请直接写 {name}')
            value = data['value']
        resolved.append((kind, var, ref_label(name, field), value))
    return resolved


def _make_run_dir():
    prefix = f'{RUN_PREFIX}{os.getpid()}-'
    try:
        if SHM.is_dir() and os.access(SHM, os.W_OK | os.X_OK):
            return Path(tempfile.mkdtemp(prefix=prefix, dir=SHM)), None
    except OSError:
        pass
    base = ROOT / 'tmp'
    secure_dir(base)
    return Path(tempfile.mkdtemp(prefix=prefix, dir=base)), {'code': 'TMP_ON_DISK'}


def _kill_group(proc):
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(proc.pid, sig)
        except (ProcessLookupError, PermissionError):
            pass
        if sig == signal.SIGTERM:
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass


def cmd_run(argv):
    args = _parse_run_args(argv)
    program = os.path.basename(args.command[0])
    refs = [ref_label(name, field) for _, _, name, field in args.bindings]
    started = time.monotonic()
    try:
        items = {}
        for _, _, name, _ in args.bindings:
            if name not in items:
                items[name] = read_item(name)
        resolved = _resolve(args.bindings, items)
        if items and allowlist_state() == 'on':
            for name in items:
                meta = read_meta(name) or {}
                allowed = meta.get('allow_cmds')
                if isinstance(allowed, list) and program not in allowed:
                    raise CliError('CMD_NOT_ALLOWED', f'{name} 只允许 {"、".join(allowed) or "（无）"} 使用')
    except CliError as exc:
        items = resolved = None
        _safe_audit('run', refs=refs, program=program, exit_code=None, error=exc.code,
                    duration_ms=int((time.monotonic() - started) * 1000), redactions=0)
        raise

    secrets = []
    for name, data in items.items():
        secrets.extend(item_values(name, data))
    items = None
    warnings = []
    for label, value in secrets:
        if len(value) < SHORT_VALUE:
            warnings.append({'code': 'SHORT_VALUE', 'ref': label})

    env = {k: v for k, v in os.environ.items()
           if not k.startswith(STRIP_ENV_PREFIXES) and k not in STRIP_ENV}
    run_dir = None
    proc = None
    result = {'exit_code': None, 'error': None, 'timed_out': False, 'interrupted': None}
    out = {'stdout': bytearray(), 'stderr': bytearray()}
    truncated = False
    redactors = {'stdout': Redactor(secrets), 'stderr': Redactor(secrets)}

    def handler(signum, frame):
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, signal.SIG_IGN)
        raise _Interrupted(signum)

    previous = {sig: signal.signal(sig, handler) for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}

    def sink(stream, data):
        nonlocal truncated
        if not data:
            return
        if args.json:
            buf = out[stream]
            room = args.max_output - len(buf)
            if room < len(data):
                truncated = True
            if room > 0:
                buf.extend(data[:room])
        else:
            target = sys.stdout.buffer if stream == 'stdout' else sys.stderr.buffer
            try:
                target.write(data)
                target.flush()
            except (BrokenPipeError, ValueError):
                pass

    try:
        for kind, var, label, value in resolved:
            if kind == 'env':
                env[var] = value
            else:
                if run_dir is None:
                    run_dir, warning = _make_run_dir()
                    if warning:
                        warnings.append(warning)
                path = run_dir / var
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
                try:
                    os.fchmod(fd, 0o600)
                    os.write(fd, value.encode('utf-8'))
                finally:
                    os.close(fd)
                env[var] = str(path)
        resolved = None
        try:
            proc = subprocess.Popen(args.command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    start_new_session=True, close_fds=True)
        except FileNotFoundError:
            raise CliError('COMMAND_NOT_FOUND', f'找不到命令 {program}') from None
        except PermissionError:
            raise CliError('COMMAND_NOT_EXECUTABLE', f'命令 {program} 无法执行') from None
        except OSError:
            raise CliError('COMMAND_NOT_EXECUTABLE', f'命令 {program} 无法执行') from None
        env = None
        deadline = started + args.timeout
        selector = selectors.DefaultSelector()
        selector.register(proc.stdout, selectors.EVENT_READ, 'stdout')
        selector.register(proc.stderr, selectors.EVENT_READ, 'stderr')
        try:
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    result['timed_out'] = True
                    break
                for key, _ in selector.select(min(remaining, 1.0)):
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    sink(key.data, redactors[key.data].feed(chunk))
            if not result['timed_out']:
                try:
                    proc.wait(timeout=max(0.0, deadline - time.monotonic()))
                except subprocess.TimeoutExpired:
                    result['timed_out'] = True
            if result['timed_out']:
                _kill_group(proc)
                drain_until = time.monotonic() + 2
                while selector.get_map() and time.monotonic() < drain_until:
                    for key, _ in selector.select(0.2):
                        chunk = os.read(key.fd, 65536)
                        if not chunk:
                            selector.unregister(key.fileobj)
                            continue
                        sink(key.data, redactors[key.data].feed(chunk))
        finally:
            selector.close()
        if result['timed_out']:
            result['exit_code'] = 124
            result['error'] = 'TIMEOUT'
        else:
            code = proc.returncode
            result['exit_code'] = code if code >= 0 else 128 - code
    except _Interrupted as exc:
        result['interrupted'] = exc.signum
        result['exit_code'] = 128 + exc.signum
        result['error'] = 'INTERRUPTED'
    except CliError as exc:
        result['error'] = exc.code
        result['cli_error'] = exc
    finally:
        try:
            if proc is not None and proc.returncode is None:
                _kill_group(proc)
            if proc is not None:
                for pipe in (proc.stdout, proc.stderr):
                    try:
                        pipe.close()
                    except OSError:
                        pass
        finally:
            if run_dir is not None:
                shutil.rmtree(run_dir, ignore_errors=True)
            for stream in ('stdout', 'stderr'):
                sink(stream, redactors[stream].flush())
            secrets = None
            for sig, old in previous.items():
                signal.signal(sig, old)

    redactions = redactors['stdout'].count + redactors['stderr'].count
    duration = int((time.monotonic() - started) * 1000)
    record = {'refs': refs, 'program': program, 'exit_code': result['exit_code'],
              'duration_ms': duration, 'redactions': redactions}
    if result['error']:
        record['error'] = result['error']
    if not _safe_audit('run', **record):
        warnings.append({'code': 'AUDIT_FAILED'})

    if 'cli_error' in result:
        raise result['cli_error']
    if args.json:
        payload = {'ok': result['error'] is None, 'exit_code': result['exit_code'], 'refs': refs,
                   'stdout': bytes(out['stdout']).decode('utf-8', 'replace'),
                   'stderr': bytes(out['stderr']).decode('utf-8', 'replace'),
                   'redactions': redactions, 'warnings': warnings, 'truncated': truncated,
                   'duration_ms': duration}
        if result['error']:
            payload['error'] = result['error']
            payload['message'] = ('命令超时，已终止整个进程组' if result['error'] == 'TIMEOUT'
                                  else '命令被中断，已终止并清理临时文件')
        emit(payload)
    else:
        summary = f'[vault] refs={",".join(refs) or "-"} exit={result["exit_code"]} redactions={redactions}'
        if result['error']:
            summary += f' error={result["error"]}'
        if warnings:
            summary += ' warnings=' + ','.join(w['code'] + (':' + w['ref'] if 'ref' in w else '') for w in warnings)
        try:
            sys.stderr.write(summary + '\n')
            sys.stderr.flush()
        except (BrokenPipeError, ValueError):
            pass
    return result['exit_code']


def _safe_audit(event, **fields):
    try:
        audit(event, **fields)
        return True
    except Exception:
        return False


# --- management commands -------------------------------------------------------

def cmd_list(argv):
    parser = JsonArgumentParser(prog='vault list')
    parser.add_argument('--prefix', default='')
    args = parser.parse_args(argv)
    if not PREFIX.fullmatch(args.prefix):
        raise CliError('BAD_ARGS', '--prefix 只能含小写字母、数字、_、-、/')
    items = []
    for name, meta in iter_meta():
        if not name.startswith(args.prefix):
            continue
        if meta is None or meta.get('corrupt'):
            items.append({'name': name, 'type': None, 'fields': None, 'warning': 'META_CORRUPT'})
            continue
        items.append({'name': name, 'type': meta.get('type'), 'fields': meta.get('fields'),
                      'purpose': meta.get('purpose'), 'saved_at': meta.get('saved_at'),
                      'source': meta.get('source'), 'allow_cmds': meta.get('allow_cmds')})
    emit({'ok': True, 'items': items})
    return 0


def _reason_secrets(name):
    try:
        return item_values(name, read_item(name))
    except CliError:
        return []


def cmd_delete(argv):
    parser = JsonArgumentParser(prog='vault delete')
    parser.add_argument('name')
    parser.add_argument('--reason')
    args = parser.parse_args(argv)
    reason = check_reason(args.reason)
    check_name(args.name)
    reason = redact_text(reason, _reason_secrets(args.name))
    result = delete_item(args.name)
    audit('delete', name=args.name, fields=result['fields'], reason=reason)
    emit(dict({'ok': True}, **result))
    return 0


def cmd_allow(argv):
    parser = JsonArgumentParser(prog='vault allow')
    parser.add_argument('name')
    parser.add_argument('--cmd', action='append', default=[])
    parser.add_argument('--clear', action='store_true')
    parser.add_argument('--reason')
    args = parser.parse_args(argv)
    reason = check_reason(args.reason)
    check_name(args.name)
    if bool(args.cmd) == bool(args.clear):
        raise CliError('BAD_ARGS', '请用 --cmd 程序名（可多次）设置清单，或用 --clear 清除，二选一')
    cmds = None
    if args.cmd:
        cmds = []
        for cmd in args.cmd:
            if not CMD_NAME.fullmatch(cmd) or cmd in ('.', '..'):
                raise CliError('BAD_ARGS', '--cmd 只写程序名（如 python3），不含路径')
            if cmd not in cmds:
                cmds.append(cmd)
    reason = redact_text(reason, _reason_secrets(args.name))
    update_meta(args.name, allow_cmds=cmds)
    audit('allow', name=args.name, allow_cmds=cmds, reason=reason)
    state = allowlist_state()
    out = {'ok': True, 'name': args.name, 'allow_cmds': cmds, 'allowlist': state}
    if state == 'off':
        out['note'] = '总开关关闭，清单暂不生效'
    emit(out)
    return 0


def cmd_allowlist(argv):
    parser = JsonArgumentParser(prog='vault allowlist')
    parser.add_argument('action', choices=('on', 'off', 'status'))
    parser.add_argument('--reason')
    args = parser.parse_args(argv)
    if args.action == 'status':
        names = [{'name': n, 'allow_cmds': m.get('allow_cmds')} for n, m in iter_meta()
                 if isinstance(m, dict) and isinstance(m.get('allow_cmds'), list)]
        emit({'ok': True, 'allowlist': allowlist_state(), 'names': names})
        return 0
    reason = check_reason(args.reason)
    with _Lock('config'):
        config = read_config()
        previous = 'on' if config.get('allowlist') == 'on' else 'off'
        config['allowlist'] = args.action
        _write_json_atomic(config_path(), config)
    audit('allowlist', state=args.action, previous=previous, reason=reason)
    emit({'ok': True, 'allowlist': args.action, 'previous': previous})
    return 0


def cmd_audit(argv):
    parser = JsonArgumentParser(prog='vault audit')
    parser.add_argument('--name')
    parser.add_argument('--since')
    parser.add_argument('--limit', type=int, default=50)
    args = parser.parse_args(argv)
    if args.name is not None:
        check_name(args.name)
    if args.since is not None:
        try:
            datetime.date.fromisoformat(args.since)
        except ValueError:
            raise CliError('BAD_ARGS', '--since 须为日期，如 2026-12-12') from None
    if not 1 <= args.limit <= 1000:
        raise CliError('BAD_ARGS', '--limit 须在 1–1000 之间')
    files = sorted(ROOT.glob('audit-*.jsonl')) + [audit_path()]
    records = []
    for path in files:
        try:
            raw = _read_private(path, 64 * 1024 * 1024)
        except (OSError, VaultError):
            continue
        for line in raw.decode('utf-8', 'replace').splitlines():
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if not isinstance(record, dict):
                continue
            if args.since and str(record.get('ts', ''))[:10] < args.since:
                continue
            if args.name:
                refs = record.get('refs') or []
                if record.get('name') != args.name and not any(
                        isinstance(r, str) and (r == args.name or r.startswith(args.name + ':')) for r in refs):
                    continue
            records.append(record)
    emit({'ok': True, 'records': records[-args.limit:]})
    return 0


def cmd_gc(argv):
    JsonArgumentParser(prog='vault gc').parse_args(argv)
    emit({'ok': True, 'removed': gc() + gc_requests()})
    return 0


# ---------------------------------------------------------------------------
# V2 stage 2 (docs/保险箱工具方案-V2.md §4, §8): on-demand entry.
# `request` creates a per-request RSA key and a D1 row; the user submits through
# the one-time page; a detached claimer (`_poll`) reads the ciphertext directly
# from D1 (no claim endpoint exists), decrypts, validates binding and field set,
# writes through write_item() and only then clears the cloud ciphertext.
# Neither the entry token nor any value is ever stored locally or audited.
# ---------------------------------------------------------------------------

REQUEST_ID = re.compile(r'r_[A-Za-z0-9_-]{16}', re.ASCII)
DEFAULT_BASE_URL = 'https://kevins-vault.accrepo.com'
CLAIM_WINDOW = 900            # cloud ciphertext lives at most 15 minutes after submit
TERMINAL = ('saved', 'expired', 'cancelled', 'locked', 'failed')
PLAINTEXT_MAX = 45000
REQUEST_KEYS = {'request_id', 'name', 'action', 'confirm_replace'}


class SqliteD1:
    """Stand-in for the D1 HTTP API on a local SQLite file (VAULT_D1_SQLITE).

    Used by tests and by the `wrangler dev --local` end-to-end run (pointing at
    miniflare's D1 file). Same result shape as D1.query()."""

    def __init__(self, path):
        self.path = path

    def query(self, sql, params=()):
        try:
            conn = sqlite3.connect(self.path, timeout=15)
        except sqlite3.Error:
            raise VaultError('D1 query failed') from None
        try:
            cur = conn.execute(sql, tuple(params))
            cols = [d[0] for d in cur.description] if cur.description else []
            rows = [dict(zip(cols, row)) for row in cur.fetchall()] if cols else []
            changed = conn.total_changes
            conn.commit()
        except sqlite3.Error:
            raise VaultError('D1 query failed') from None
        finally:
            conn.close()
        return {'success': True, 'results': rows, 'meta': {'changes': changed}}


def make_d1():
    path = os.environ.get('VAULT_D1_SQLITE')
    try:
        return SqliteD1(path) if path else D1()
    except VaultError:
        raise CliError('NETWORK', '无法连接 Cloudflare D1（检查运维配置与网络）') from None


def d1_query(db, sql, params=()):
    try:
        return db.query(sql, params)
    except VaultError:
        raise CliError('NETWORK', '访问 Cloudflare D1 失败（网络或云端错误），结果不明时请先用 vault status 查看') from None


def base_url():
    url = (os.environ.get('VAULT_BASE_URL') or DEFAULT_BASE_URL).rstrip('/')
    if not re.fullmatch(r'https://[A-Za-z0-9.-]+|http://(localhost|127\.0\.0\.1)(:\d+)?', url):
        raise CliError('BAD_ARGS', 'VAULT_BASE_URL 必须是 https 地址（本地测试可用 http://localhost）')
    return url


def request_dir(rid):
    if not isinstance(rid, str) or not REQUEST_ID.fullmatch(rid):
        raise CliError('BAD_ARGS', '请求 ID 格式不正确，应形如 r_ 加 16 个字符')
    return ROOT / 'requests' / rid


def load_state(rid):
    path = request_dir(rid) / 'state.json'
    try:
        data = json.loads(_read_private(path, 65536).decode('utf-8'))
    except FileNotFoundError:
        raise CliError('NOT_FOUND', f'本机没有请求 {rid}') from None
    except (OSError, ValueError, VaultError):
        raise CliError('CORRUPT', f'请求 {rid} 的本地状态已损坏') from None
    if not isinstance(data, dict) or data.get('request_id') != rid:
        raise CliError('CORRUPT', f'请求 {rid} 的本地状态已损坏')
    return data


def save_state(st):
    _write_json_atomic(request_dir(st['request_id']) / 'state.json', st)


def drop_key(rid):
    key = request_dir(rid) / 'key.pem'
    try:
        key.unlink()
        _fsync_dir(key.parent)
    except FileNotFoundError:
        pass


def refs_for(st):
    if st.get('type') == 'fields':
        return ['vault:' + st['name'] + ':' + f for f in st['fields']]
    return ['vault:' + st['name']]


def iso(ts):
    return datetime.datetime.fromtimestamp(ts).astimezone().isoformat(timespec='seconds')


def status_payload(st):
    out = {'ok': True, 'request_id': st['request_id'], 'name': st['name'], 'status': st['status'],
           'type': st['type'], 'fields': st.get('fields'), 'action': st['action'],
           'expires_at': iso(st['expires_at'])}
    if st['status'] == 'saved':
        out['refs'] = refs_for(st)
        out['saved_at'] = st.get('saved_at')
    if st.get('error'):
        out['error'] = st['error']
    if st.get('cloud_cleanup_pending'):
        out['warning'] = 'CLOUD_CLEANUP_PENDING'
    return out


class _TryLock(_Lock):
    """Non-blocking flock; `acquired` tells whether this process holds it."""

    def __enter__(self):
        directory = ROOT / 'locks'
        secure_dir(directory)
        path = directory / (hashlib.sha256(self.key.encode('utf-8')).hexdigest()[:40] + '.lock')
        self.fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.acquired = True
        except BlockingIOError:
            self.acquired = False
        return self

    def __exit__(self, *exc):
        try:
            if self.acquired:
                fcntl.flock(self.fd, fcntl.LOCK_UN)
        finally:
            os.close(self.fd)
        return False


def finish(st, status, error=None, keep_key=False):
    st['status'] = status
    if error:
        st['error'] = error
    else:
        st.pop('error', None)
    st['finished_at'] = now_iso()
    if not keep_key:
        drop_key(st['request_id'])
    save_state(st)
    fields = {'request_id': st['request_id'], 'name': st['name']}
    if error:
        fields['error'] = error
    _safe_audit(status, **fields)
    return st


def cloud_cleanup(db, st, tries=3):
    """Clear ciphertext and mark done — only ever called after a successful local write."""
    for attempt in range(tries):
        try:
            db.query('''UPDATE requests SET status = 'done', ciphertext = NULL, wrapped_key = NULL, iv = NULL
                WHERE id = ? AND status IN ('submitted', 'done')''', (st['request_id'],))
            st.pop('cloud_cleanup_pending', None)
            return True
        except VaultError:
            if attempt + 1 < tries:
                time.sleep(1)
    st['cloud_cleanup_pending'] = True
    return False


def _decrypt_envelope(rid, row):
    wrapped = decode64(row.get('wrapped_key'), 384)
    iv = decode64(row.get('iv'), 12)
    ciphertext = decode64(row.get('ciphertext'), (17, PLAINTEXT_MAX + 16))
    pem = _read_private(request_dir(rid) / 'key.pem', 16384)
    private = serialization.load_pem_private_key(pem, password=None)
    aes_key = private.decrypt(wrapped, padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                                                    algorithm=hashes.SHA256(), label=None))
    if len(aes_key) != 32:
        raise VaultError('bad key')
    return json.loads(AESGCM(aes_key).decrypt(iv, ciphertext, None).decode('utf-8'))


def _validated_item(st, row, data):
    """Return (error_code, item). Never include values in errors."""
    if not isinstance(data, dict):
        return 'FIELDS_MISMATCH', None
    replace = st['action'] == 'replace'
    if (data.get('request_id') != st['request_id'] or data.get('name') != st['name']
            or data.get('action') != st['action'] or not isinstance(data.get('confirm_replace'), bool)
            or (replace and (data['confirm_replace'] is not True or row.get('confirm_replace') != 1))):
        return 'BINDING', None
    try:
        if st['type'] == 'single':
            if set(data) != REQUEST_KEYS | {'value'}:
                return 'FIELDS_MISMATCH', None
            _check_value(data['value'], 0)
            return None, {'value': data['value']}
        values = data.get('fields')
        if set(data) != REQUEST_KEYS | {'fields'} or not isinstance(values, dict) or set(values) != set(st['fields']):
            return 'FIELDS_MISMATCH', None
        total = 0
        for field in st['fields']:
            total = _check_value(values[field], total)
        return None, {'fields': [(f, values[f]) for f in st['fields']]}
    except CliError:
        return 'FIELDS_MISMATCH', None


def claim_request(db, st, row):
    """Decrypt, validate and save one submitted request. Cloud ciphertext is only
    cleared after write_item() (with fsync) succeeded."""
    rid = st['request_id']
    try:
        data = _decrypt_envelope(rid, row)
    except Exception:
        return finish(st, 'failed', 'DECRYPT', keep_key=True)
    error, item = _validated_item(st, row, data)
    data = None
    if error:
        return finish(st, 'failed', error, keep_key=True)
    try:
        write_item(st['name'], item, 'replace' if st['action'] == 'replace' else 'add',
                   purpose=st.get('purpose'), source=rid)
    except CliError as exc:
        return finish(st, 'failed', 'CONFLICT' if exc.code == 'ALREADY_EXISTS' else 'WRITE', keep_key=True)
    except Exception:
        return finish(st, 'failed', 'WRITE', keep_key=True)
    finally:
        item = None
    # Persist "saved" before touching the cloud so a crash here never re-claims.
    st['status'] = 'saved'
    st['saved_at'] = now_iso()
    st['cloud_cleanup_pending'] = True
    st.pop('error', None)
    save_state(st)
    cloud_cleanup(db, st)
    drop_key(rid)
    save_state(st)
    _safe_audit('saved', request_id=rid, name=st['name'], type=st['type'], fields=st.get('fields'),
                action=st['action'])
    return st


def poll_once(db, rid, claim=False):
    """Refresh one request from D1; with claim=True also take a submitted envelope."""
    with _Lock('request:' + rid):
        st = load_state(rid)
        if st['status'] == 'saved' and st.get('cloud_cleanup_pending') and claim:
            cloud_cleanup(db, st, tries=1)
            save_state(st)
        if st['status'] in TERMINAL:
            return st
        now = int(time.time())
        rows = d1_query(db, '''SELECT status, expires_at, submitted_at, ciphertext, wrapped_key, iv, confirm_replace
            FROM requests WHERE id = ?''', (rid,))['results']
        row = rows[0] if rows else None
        if row is None:
            return finish(st, 'expired')
        remote = row.get('status')
        if remote == 'pending':
            if isinstance(row.get('expires_at'), int) and row['expires_at'] <= now:
                return finish(st, 'expired')
            return st
        if remote in ('expired', 'cancelled', 'locked'):
            return finish(st, remote)
        if remote == 'done':
            meta = read_meta(st['name']) or {}
            if meta.get('source') == rid:
                st['saved_at'] = meta.get('saved_at')
                return finish(st, 'saved')
            return finish(st, 'failed', 'UNKNOWN')
        if remote == 'submitted':
            submitted = row.get('submitted_at') or now
            if now > submitted + CLAIM_WINDOW:
                return finish(st, 'expired')
            if st['status'] != 'submitted':
                st['status'] = 'submitted'
                save_state(st)
            if claim:
                return claim_request(db, st, row)
        return st


def spawn_poller(rid):
    if os.environ.get('VAULT_NO_POLLER') == '1':
        return None
    proc = subprocess.Popen([sys.executable, os.path.abspath(__file__), '_poll', rid],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            start_new_session=True, close_fds=True)
    return proc.pid


def poll_interval(elapsed):
    override = os.environ.get('VAULT_POLL_INTERVAL')
    if override:
        try:
            return max(0.05, float(override))
        except ValueError:
            pass
    return 2.0 if elapsed < 30 else 5.0


def cmd_poll(argv):
    """Hidden: detached claimer for one request (started by request/resume)."""
    rid = argv[0] if len(argv) == 1 else None
    request_dir(rid)
    with _TryLock('poller:' + rid) as lock:
        if not lock.acquired:
            return 0       # another claimer is already running
        db = make_d1()
        started = time.monotonic()
        while True:
            try:
                st = poll_once(db, rid, claim=True)
            except CliError as exc:
                if exc.code != 'NETWORK':
                    return exc.exit_code
                st = load_state(rid)
            if st['status'] in TERMINAL:
                return 0
            if time.time() > st['expires_at'] + CLAIM_WINDOW:
                with _Lock('request:' + rid):
                    st = load_state(rid)
                    if st['status'] not in TERMINAL:
                        finish(st, 'expired')
                return 0
            time.sleep(poll_interval(time.monotonic() - started))


def _new_keypair():
    private = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    numbers = private.public_key().public_numbers()

    def integer64(n):
        return url64(n.to_bytes((n.bit_length() + 7) // 8, 'big'))
    jwk = json.dumps({'kty': 'RSA', 'n': integer64(numbers.n), 'e': integer64(numbers.e), 'alg': 'RSA-OAEP-256',
                      'ext': True, 'key_ops': ['encrypt']}, separators=(',', ':'))
    pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    return jwk, pem


def _active_request(db, name):
    rows = d1_query(db, "SELECT id FROM requests WHERE name = ? AND status IN ('pending', 'submitted')", (name,))['results']
    return rows[0]['id'] if rows else None


def cmd_request(argv):
    parser = JsonArgumentParser(prog='vault request')
    parser.add_argument('name')
    parser.add_argument('--purpose')
    parser.add_argument('--field', action='append', default=[])
    parser.add_argument('--replace', action='store_true')
    parser.add_argument('--ttl', type=int, default=10)
    parser.add_argument('--requester')
    parser.add_argument('--wait', action='store_true')
    parser.add_argument('--timeout', type=int)
    args = parser.parse_args(argv)
    name = check_name(args.name)
    purpose = (args.purpose or '').strip()
    if not purpose or len(purpose) > 200:
        raise CliError('BAD_ARGS', '--purpose 必填，写明用途，不超过 200 字')
    requester = (args.requester if args.requester is not None else session_id()).strip() or 'unknown'
    if len(requester) > 100:
        raise CliError('BAD_ARGS', '--requester 不能超过 100 字')
    if not 5 <= args.ttl <= 30:
        raise CliError('BAD_ARGS', '--ttl 须在 5–30 分钟之间（默认 10）')
    if args.timeout is not None and not 1 <= args.timeout <= 86400:
        raise CliError('BAD_ARGS', '--timeout 须在 1–86400 秒之间')
    fields = check_field_names(args.field) if args.field else None
    kind = 'fields' if fields else 'single'

    exists = _exists(item_path(name))
    if exists and not args.replace:
        raise CliError('ALREADY_EXISTS', f'{name} 已存在；如需替换请加 --replace，并由用户在页面勾选确认')
    action = 'replace' if exists else 'add'
    old_fields = None
    if action == 'replace':
        meta = read_meta(name)
        old_fields = meta.get('fields') if isinstance(meta, dict) and not meta.get('corrupt') else None

    db = make_d1()
    link_base = base_url()
    # Retire this name's stale rows (as the cron would) so they do not block a new request.
    d1_query(db, "UPDATE requests SET status = 'expired' WHERE name = ? AND status = 'pending' AND expires_at <= unixepoch()", (name,))
    d1_query(db, '''UPDATE requests SET status = 'expired', ciphertext = NULL, wrapped_key = NULL, iv = NULL
        WHERE name = ? AND status = 'submitted' AND submitted_at <= unixepoch() - 900''', (name,))
    active = _active_request(db, name)
    if active:
        raise CliError('REQUEST_IN_PROGRESS', '该名称已有进行中的请求，请复用原链接', request_id=active)

    rid = 'r_' + url64(os.urandom(12))
    token = url64(os.urandom(32))
    jwk, pem = _new_keypair()
    created = int(time.time())
    expires = created + args.ttl * 60
    directory = request_dir(rid)
    secure_dir(directory)
    st = {'request_id': rid, 'name': name, 'type': kind, 'fields': fields, 'old_fields': old_fields,
          'action': action, 'purpose': purpose, 'requester': requester, 'created_at': created,
          'expires_at': expires, 'status': 'pending'}
    try:
        atomic_file(directory / 'key.pem', pem, 'add')
        pem = None
        save_state(st)
        try:
            db.query('''INSERT INTO requests (id, name, type, fields, old_fields, action, purpose, requester,
                public_jwk, entry_digest, status, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)''',
                     (rid, name, kind, json.dumps(fields) if fields else None,
                      json.dumps(old_fields) if old_fields else None, action, purpose, requester, jwk,
                      hashlib.sha256(token.encode('ascii')).hexdigest(), created, expires))
        except VaultError:
            active = None
            try:
                active = _active_request(db, name)
            except CliError:
                pass
            if active:
                raise CliError('REQUEST_IN_PROGRESS', '该名称已有进行中的请求，请复用原链接', request_id=active) from None
            raise CliError('NETWORK', '访问 Cloudflare D1 失败，请求未建立') from None
    except BaseException:
        shutil.rmtree(directory, ignore_errors=True)
        raise
    st['poller_pid'] = spawn_poller(rid)
    save_state(st)
    _safe_audit('request', request_id=rid, name=name, type=kind, fields=fields, action=action,
                requester=requester, ttl_minutes=args.ttl)
    out = {'ok': True, 'status': 'pending', 'request_id': rid, 'name': name, 'type': kind, 'fields': fields,
           'action': action, 'expires_at': iso(expires), 'link': f'{link_base}/r#{rid}.{token}'}
    token = None
    if args.replace and action == 'add':
        out['note'] = 'REPLACE_TARGET_MISSING'
    if action == 'replace':
        out['old_fields'] = old_fields
        if old_fields != fields:
            out['warning'] = 'FIELDS_CHANGED'
    emit(out)
    if args.wait:
        # --wait prints a second JSON line with the final result.
        timeout = args.timeout if args.timeout is not None else args.ttl * 60
        return _wait(db, rid, timeout)
    return 0


def _wait(db, rid, timeout):
    deadline = time.monotonic() + timeout
    while True:
        try:
            st = poll_once(db, rid)
        except CliError as exc:
            if exc.code != 'NETWORK':
                raise
            st = load_state(rid)
        if st['status'] in TERMINAL or time.monotonic() >= deadline:
            break
        time.sleep(min(poll_interval(0), max(0.05, deadline - time.monotonic())))
    out = status_payload(st)
    status = st['status']
    if status == 'saved':
        emit(out)
        return 0
    out['ok'] = False
    if status == 'failed':
        code = st.get('error') or 'FAILED'
        out['message'] = '领取失败（不写盘、不删云端密文）；可修复后用 vault resume，或取消后重新发起'
        emit(out)
        return EXIT_CODES.get(code, 8)
    if status in ('expired', 'cancelled', 'locked'):
        out['error'] = status.upper()
        out['message'] = {'expired': '请求已过期，问用户是否还需要再重新发起', 'cancelled': '请求已撤销',
                          'locked': '失败次数过多，请求已锁定，可能有人在试链接'}[status]
        emit(out)
        return 5
    out['error'] = 'WAIT_TIMEOUT'
    out['message'] = '等待超时，请求仍在进行，可稍后 vault status 或再次 vault wait'
    emit(out)
    return 5


def _single_id(argv, prog, extra=None):
    parser = JsonArgumentParser(prog=prog)
    parser.add_argument('request_id')
    for flag in extra or ():
        parser.add_argument(flag, type=int)
    args = parser.parse_args(argv)
    request_dir(args.request_id)
    return args


def cmd_status(argv):
    args = _single_id(argv, 'vault status')
    st = load_state(args.request_id)
    out = None
    if st['status'] not in TERMINAL:
        try:
            st = poll_once(make_d1(), args.request_id)
        except CliError as exc:
            if exc.code != 'NETWORK':
                raise
            out = status_payload(load_state(args.request_id))
            out['warning'] = 'NETWORK'
    out = out or status_payload(st)
    if out['status'] in ('pending', 'submitted'):
        with _TryLock('poller:' + args.request_id) as lock:
            if lock.acquired:   # nobody holds the claimer lock -> no claimer running
                out['claimer'] = 'stopped'
                out['message'] = '后台领取进程未运行，请用 vault resume 继续领取'
    emit(out)
    return 0


def cmd_wait(argv):
    args = _single_id(argv, 'vault wait', ['--timeout'])
    st = load_state(args.request_id)
    timeout = args.timeout
    if timeout is None:
        timeout = max(1, int(st['expires_at'] - time.time()) + 30)
    if not 1 <= timeout <= 86400:
        raise CliError('BAD_ARGS', '--timeout 须在 1–86400 秒之间')
    db = make_d1() if st['status'] not in TERMINAL else None
    return _wait(db, args.request_id, timeout)


def cmd_cancel(argv):
    args = _single_id(argv, 'vault cancel')
    rid = args.request_id
    db = make_d1()
    with _Lock('request:' + rid):
        st = load_state(rid)
        # A failed claim can still be cancelled: that drops the cloud ciphertext and the local key.
        if st['status'] in TERMINAL and st['status'] != 'failed':
            raise CliError('ALREADY_FINISHED', f'请求已结束（{st["status"]}），无需撤销', status=st['status'])
        result = d1_query(db, '''UPDATE requests SET status = 'cancelled', ciphertext = NULL, wrapped_key = NULL, iv = NULL
            WHERE id = ? AND status IN ('pending', 'submitted')''', (rid,))
        if changes(result) != 1:
            rows = d1_query(db, 'SELECT status FROM requests WHERE id = ?', (rid,))['results']
            remote = rows[0]['status'] if rows else 'expired'
            if remote in ('expired', 'cancelled', 'locked'):
                finish(st, remote)
                raise CliError('ALREADY_FINISHED', f'请求已结束（{remote}），无需撤销', status=remote)
            raise CliError('ALREADY_FINISHED', '请求已在保存中，无法撤销', status=remote)
        finish(st, 'cancelled')
    emit(status_payload(st))
    return 0


def cmd_resume(argv):
    args = _single_id(argv, 'vault resume')
    rid = args.request_id
    db = make_d1()
    with _Lock('request:' + rid):
        st = load_state(rid)
        if st['status'] in ('expired', 'cancelled', 'locked'):
            raise CliError(st['status'].upper(), f'请求已结束（{st["status"]}），请重新发起', status=st['status'])
        if st['status'] == 'failed':
            if not _exists(request_dir(rid) / 'key.pem'):
                raise CliError('EXPIRED', '请求私钥已删除，无法继续领取，请重新发起', status='failed')
            st['status'] = 'pending'
            st.pop('error', None)
            save_state(st)
            _safe_audit('resume', request_id=rid, name=st['name'])
    st = poll_once(db, rid, claim=True)
    if st['status'] not in TERMINAL:
        st['poller_pid'] = spawn_poller(rid)
        with _Lock('request:' + rid):
            fresh = load_state(rid)
            fresh['poller_pid'] = st['poller_pid']
            save_state(fresh)
            st = fresh
    emit(status_payload(st))
    return 0


def gc_requests(now=None):
    """Delete request keys once the claim window is over; drop old terminal state dirs."""
    now = time.time() if now is None else now
    base = ROOT / 'requests'
    removed = 0
    try:
        entries = list(os.scandir(base))
    except OSError:
        return 0
    for entry in entries:
        if not REQUEST_ID.fullmatch(entry.name) or not entry.is_dir(follow_symlinks=False):
            continue
        try:
            st = load_state(entry.name)
        except CliError:
            continue
        over = now > st.get('expires_at', 0) + CLAIM_WINDOW
        try:
            if over and (Path(entry.path) / 'key.pem').exists():
                with _TryLock('request:' + entry.name) as lock:
                    if lock.acquired:
                        st = load_state(entry.name)
                        if st['status'] not in TERMINAL:
                            finish(st, 'expired')
                        else:
                            drop_key(entry.name)
                        removed += 1
            elif over and st['status'] in TERMINAL and now - (Path(entry.path) / 'state.json').stat().st_mtime > 7 * 86400:
                shutil.rmtree(entry.path, ignore_errors=True)
                removed += 1
        except OSError:
            continue
    return removed


V2_HANDLERS = {'run': cmd_run, 'list': cmd_list, 'delete': cmd_delete, 'allow': cmd_allow,
               'allowlist': cmd_allowlist, 'audit': cmd_audit, 'gc': cmd_gc,
               'request': cmd_request, 'status': cmd_status, 'wait': cmd_wait, 'cancel': cmd_cancel,
               'resume': cmd_resume, '_poll': cmd_poll}


def v2_main(argv):
    try:
        return V2_HANDLERS[argv[0]](argv[1:])
    except CliError as exc:
        emit(exc.payload())
        return exc.exit_code
    except _Interrupted as exc:
        return 128 + exc.signum
    except Exception:
        # Generic message only: exception text could contain sensitive details.
        emit({'ok': False, 'error': 'INTERNAL', 'message': '操作失败（详细原因不显示，以免带出敏感内容）'})
        return 8


def legacy_main(argv):
    parser = argparse.ArgumentParser(prog='vault', description='Local Kevin\'s Vault operator (legacy flow)')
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
    args = parser.parse_args(argv)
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


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    if not argv or argv[0] != 'gc':
        try:
            gc()  # every invocation cleans run temp dirs left by a SIGKILLed CLI
            gc_requests()
        except Exception:
            pass
    # `status` with no argument is the legacy vault status; `status REQUEST_ID` is V2.
    if argv and (argv[0] in V2_COMMANDS or argv[0] == '_poll') and not (argv[0] == 'status' and len(argv) == 1):
        return v2_main(argv)
    if argv and argv[0] in LEGACY_COMMANDS:
        return legacy_main(argv)
    if argv and argv[0] in ('-h', '--help', 'help'):
        emit({'ok': True, 'commands': list(V2_COMMANDS), 'legacy_commands': list(LEGACY_COMMANDS),
              'message': '没有读取或写入原文值的命令；取用凭据只能用 vault run'})
        return 0
    emit({'ok': False, 'error': 'BAD_ARGS',
          'message': '未知命令；可用命令：' + '、'.join(V2_COMMANDS) + '（没有 get/show/export/set 等读取或写入原文值的命令）'})
    return 2


if __name__ == '__main__':
    sys.exit(main())
