"""V2 stage-2 tests (docs/保险箱工具方案-V2.md §4, §10.3).

* RequestSQL: offline SQL invariants of migrations/0004_requests.sql and the exact
  Worker statements in worker/requests-sql.json (sqlite3, no network).
* RequestCLI: `vault request/status/wait/cancel/resume` and the claimer, against a
  local SQLite file standing in for D1 (VAULT_D1_SQLITE) and a temporary VAULT_HOME.

Fixture values are only ordinary daily sentences. Run: python3 scripts/test_v2_request.py -v
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
VAULT = HERE / 'vault.py'
sys.path.insert(0, str(HERE))
import vault  # noqa: E402

SQL = json.loads((PROJECT / 'worker' / 'requests-sql.json').read_text())
MIGRATIONS = sorted((PROJECT / 'migrations').glob('*.sql'))

NOTE = '今天下午三点开会'
NOTE2 = '明天上午去买菜'
USER = '周末去公园散步'
PASS = '晚饭后记得倒垃圾'
PHONE = '下周二给奶奶打电话'
VALUES = [NOTE, NOTE2, USER, PASS, PHONE]


def make_db(path):
    db = sqlite3.connect(path)
    for migration in MIGRATIONS:
        db.executescript(migration.read_text())
    db.commit()
    return db


def digest(token):
    return hashlib.sha256(token.encode('ascii')).hexdigest()


class RequestSQL(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / 'd1.sqlite'
        self.db = make_db(self.path)

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def add(self, rid='r_one', name='demo/note', token='right-token', ttl=600, action='add',
            type_='single', fields=None, status='pending', created=None):
        created = int(time.time()) if created is None else created
        self.db.execute('''INSERT INTO requests (id, name, type, fields, old_fields, action, purpose, requester,
            public_jwk, entry_digest, status, created_at, expires_at) VALUES (?,?,?,?,NULL,?,?,?,?,?,?,?,?)''',
                        (rid, name, type_, fields, action, '提醒开会', '测试机器人', '{}', digest(token), status,
                         created, created + ttl))
        self.db.commit()

    def view(self, rid='r_one', token='right-token'):
        return self.db.execute(SQL['view'], (rid, digest(token))).fetchone()

    def submit(self, rid='r_one', token='right-token', confirm=0, db=None):
        db = db or self.db
        row = db.execute(SQL['submit'], (rid, digest(token), 'Y2lwaGVy', 'a2V5', 'aXY=', confirm)).fetchone()
        db.commit()
        return row

    def status(self, rid='r_one'):
        return self.db.execute('SELECT status, attempts FROM requests WHERE id = ?', (rid,)).fetchone()

    def test_s01_unique_active_name(self):
        self.add('r_one')
        with self.assertRaises(sqlite3.IntegrityError):
            self.add('r_two')
        self.submit()
        with self.assertRaises(sqlite3.IntegrityError):
            self.add('r_two')   # submitted is still in progress
        self.db.execute("UPDATE requests SET status = 'done'")
        self.add('r_two')      # finished requests do not block a new one
        self.add('r_three', name='demo/other')

    def test_s02_ttl_check(self):
        for ttl in (299, 1801, 60, 3600):
            with self.assertRaises(sqlite3.IntegrityError):
                self.add('r_bad', ttl=ttl)
        self.add('r_five', ttl=300)
        self.add('r_thirty', name='demo/other', ttl=1800)

    def test_s03_type_status_checks(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.add('r_bad', type_='fields', fields=None)
        with self.assertRaises(sqlite3.IntegrityError):
            self.add('r_bad', type_='single', fields='["a","b"]')
        with self.assertRaises(sqlite3.IntegrityError):
            self.add('r_bad', status='saved')
        with self.assertRaises(sqlite3.IntegrityError):
            self.add('r_bad', action='modify')

    def test_s04_token_hash_view(self):
        self.add()
        self.assertIsNone(self.view(token='wrong-token'))
        self.assertIsNone(self.view(rid='r_none'))
        row = self.view()
        self.assertEqual(row[0], 'demo/note')
        stored = self.db.execute('SELECT entry_digest FROM requests').fetchone()[0]
        self.assertEqual(stored, digest('right-token'))
        self.assertNotIn('right-token', stored)
        # view does not consume the token
        self.assertIsNotNone(self.view())

    def test_s05_submit_once(self):
        self.add()
        self.assertEqual(self.submit(), ('r_one',))
        self.assertIsNone(self.submit())
        self.assertIsNone(self.view())           # link no longer usable after one submit
        status, action, token_ok, live, attempts = self.db.execute(SQL['classify'], ('r_one', digest('right-token'))).fetchone()
        self.assertEqual((status, token_ok), ('submitted', 1))   # worker answers 409
        self.assertEqual(self.db.execute('SELECT ciphertext, submitted_at IS NOT NULL FROM requests').fetchone(), ('Y2lwaGVy', 1))

    def test_s06_wrong_token_cannot_submit(self):
        self.add()
        self.assertIsNone(self.submit(token='wrong-token'))
        self.assertEqual(self.status()[0], 'pending')

    def test_s07_five_failures_lock(self):
        self.add()
        for i in range(4):
            self.db.execute(SQL['fail'], ('r_one',))
            self.assertEqual(self.status(), ('pending', i + 1))
        self.db.execute(SQL['fail'], ('r_one',))
        self.assertEqual(self.status(), ('locked', 5))
        self.assertIsNone(self.view())
        self.assertIsNone(self.submit())
        self.db.execute(SQL['fail'], ('r_one',))   # no further change after locking
        self.assertEqual(self.status(), ('locked', 5))

    def test_s08_replace_requires_confirm(self):
        self.add(action='replace')
        self.assertIsNone(self.submit(confirm=0))
        self.assertEqual(self.status()[0], 'pending')
        self.assertEqual(self.submit(confirm=1), ('r_one',))
        self.assertEqual(self.db.execute('SELECT confirm_replace FROM requests').fetchone(), (1,))

    def test_s09_expired(self):
        self.add(created=int(time.time()) - 700)
        self.assertIsNone(self.view())
        self.assertIsNone(self.submit())
        self.assertEqual(self.db.execute(SQL['classify'], ('r_one', digest('right-token'))).fetchone()[3], 0)

    def test_s10_cron(self):
        now = int(time.time())
        self.add('r_old_pending', name='a/a', created=now - 700)
        self.add('r_live_pending', name='a/b')
        self.add('r_old_sub', name='a/c', created=now - 1200)
        self.add('r_new_sub', name='a/d')
        self.add('r_week', name='a/e', created=now - 8 * 86400)
        self.add('r_day', name='a/f', created=now - 86400)
        self.db.execute("UPDATE requests SET status='submitted', submitted_at=?, ciphertext='Y2lwaGVy', wrapped_key='a2V5', iv='aXY=' WHERE id='r_old_sub'", (now - 901,))
        self.db.execute("UPDATE requests SET status='submitted', submitted_at=?, ciphertext='Y2lwaGVy', wrapped_key='a2V5', iv='aXY=' WHERE id='r_new_sub'", (now - 60,))
        self.db.execute("UPDATE requests SET status='done' WHERE id IN ('r_week', 'r_day')")
        for statement in SQL['cron']:
            self.db.execute(statement, (now,) if '?1' in statement else ())
        rows = dict((r[0], r[1:]) for r in self.db.execute('SELECT id, status, ciphertext FROM requests'))
        self.assertEqual(rows['r_old_pending'], ('expired', None))
        self.assertEqual(rows['r_live_pending'], ('pending', None))
        self.assertEqual(rows['r_old_sub'], ('expired', None))
        self.assertEqual(rows['r_new_sub'], ('submitted', 'Y2lwaGVy'))
        self.assertNotIn('r_week', rows)
        self.assertEqual(rows['r_day'], ('done', None))

    def test_s11_concurrent_submit_only_one(self):
        self.add()
        barrier = threading.Barrier(4)
        outcomes = []

        def run():
            conn = sqlite3.connect(self.path, timeout=10)
            barrier.wait()
            outcomes.append(self.submit(db=conn))
            conn.close()
        threads = [threading.Thread(target=run) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sum(1 for o in outcomes if o), 1)

    def test_s12_rate_limit(self):
        for i in range(1, 22):
            hits = self.db.execute(SQL['rate'], ('client', 100)).fetchone()[0]
            self.assertEqual(hits, i)
        self.assertGreater(hits, 20)


# --- CLI and claimer -----------------------------------------------------------

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402


def b64(data):
    return base64.b64encode(data).decode('ascii')


def encrypt_for(jwk_text, payload):
    """What the browser does: AES-256-GCM + RSA-OAEP-SHA256 envelope."""
    jwk = json.loads(jwk_text)
    num = lambda s: int.from_bytes(base64.urlsafe_b64decode(s + '=' * (-len(s) % 4)), 'big')
    public = rsa.RSAPublicNumbers(num(jwk['e']), num(jwk['n'])).public_key()
    key, iv = os.urandom(32), os.urandom(12)
    data = payload if isinstance(payload, bytes) else json.dumps(payload, ensure_ascii=False).encode('utf-8')
    ciphertext = AESGCM(key).encrypt(iv, data, None)
    wrapped = public.encrypt(key, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    return b64(ciphertext), b64(wrapped), b64(iv)


class RequestCLI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='vault-v2-req-')
        self.home = os.path.join(self.tmp, 'home')
        self.dbpath = os.path.join(self.tmp, 'd1.sqlite')
        make_db(self.dbpath).close()
        self.outputs = []

    def tearDown(self):
        for line in subprocess.run(['pgrep', '-f', self.home], capture_output=True, text=True).stdout.split():
            try:
                os.kill(int(line), 9)
            except OSError:
                pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    # helpers
    def env(self, poller=False, **extra):
        env = {k: v for k, v in os.environ.items() if not k.startswith('CLOUDFLARE_')
               and k not in ('VAULT_REQUESTER', 'VAULT_ROSTER', 'PI_SESSION_NAME')}
        env.update(VAULT_HOME=self.home, VAULT_D1_SQLITE=self.dbpath, VAULT_ROSTER=os.path.join(self.tmp, 'no-roster.md'), VAULT_POLL_INTERVAL='0.1',
                   PI_SESSION_ID='test-session')
        if not poller:
            env['VAULT_NO_POLLER'] = '1'
        env.update(extra)
        return env

    def cli(self, *args, poller=False, **extra):
        proc = subprocess.run([sys.executable, str(VAULT), *args], env=self.env(poller, **extra),
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
        self.outputs.append(proc.stdout + proc.stderr)
        lines = [l for l in proc.stdout.splitlines() if l.strip()]
        proc.json = json.loads(lines[-1]) if lines else None
        proc.lines = [json.loads(l) for l in lines]
        return proc

    def request(self, *args, poller=False):
        proc = self.cli('request', *args, poller=poller)
        if proc.returncode == 0:
            rid, token = proc.json['link'].split('#', 1)[1].split('.', 1)
            proc.rid, proc.token = rid, token
        return proc

    def db(self):
        return sqlite3.connect(self.dbpath)

    def row(self, rid):
        conn = self.db()
        conn.row_factory = sqlite3.Row
        try:
            r = conn.execute('SELECT * FROM requests WHERE id = ?', (rid,)).fetchone()
            return dict(r) if r else None
        finally:
            conn.close()

    def browser_submit(self, req, payload=None, confirm=None, raw=None, **override):
        """Encrypt like the page and run the exact Worker submit SQL."""
        row = self.row(req.rid)
        if payload is None:
            payload = {'request_id': req.rid, 'name': row['name'], 'action': row['action'],
                       'confirm_replace': row['action'] == 'replace'}
            payload.update(override)
        confirm = (row['action'] == 'replace') if confirm is None else confirm
        ciphertext, wrapped, iv = encrypt_for(row['public_jwk'], raw if raw is not None else payload)
        conn = self.db()
        try:
            got = conn.execute(SQL['submit'], (req.rid, digest(req.token), ciphertext, wrapped, iv, 1 if confirm else 0)).fetchone()
            conn.commit()
        finally:
            conn.close()
        self.assertIsNotNone(got, 'worker SQL rejected the submit')

    def seed(self, name, item, **kw):
        old = vault.ROOT
        vault.ROOT = Path(self.home)
        try:
            return vault.write_item(name, item, 'add', **kw)
        finally:
            vault.ROOT = old

    def item(self, name):
        return json.loads((Path(self.home) / 'secrets' / (name + '.json')).read_text())

    def audit(self):
        path = Path(self.home) / 'audit.jsonl'
        return [json.loads(l) for l in path.read_text().splitlines()] if path.exists() else []

    def assert_no_values(self):
        """No value in any output, request state, audit or D1 column outside ciphertext."""
        blobs = list(self.outputs)
        for path in Path(self.home).rglob('*'):
            if path.is_file() and 'secrets' not in path.relative_to(self.home).parts[:1]:
                blobs.append(path.read_text(errors='replace'))
        conn = self.db()
        for r in conn.execute('SELECT name, fields, old_fields, purpose, requester, public_jwk, entry_digest FROM requests'):
            blobs.append(json.dumps(r, ensure_ascii=False))
        conn.close()
        for blob in blobs:
            for value in VALUES:
                self.assertNotIn(value, blob)

    # C01-C06: request creation ------------------------------------------------
    def test_c01_single_request(self):
        req = self.request('demo/note', '--purpose', '提醒开会', '--requester', '测试机器人')
        self.assertEqual(req.returncode, 0, req.stdout)
        out = req.json
        self.assertEqual((out['ok'], out['status'], out['type'], out['fields'], out['action']), (True, 'pending', 'single', None, 'add'))
        self.assertRegex(out['link'], r'^https://kevins-vault\.accrepo\.com/r#r_[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]{43}$')
        self.assertEqual(out['request_id'], req.rid)
        row = self.row(req.rid)
        self.assertEqual(row['entry_digest'], digest(req.token))
        self.assertEqual((row['status'], row['type'], row['fields'], row['requester'], row['purpose']), ('pending', 'single', None, '测试机器人', '提醒开会'))
        self.assertEqual(row['expires_at'] - row['created_at'], 600)
        directory = Path(self.home) / 'requests' / req.rid
        self.assertEqual(stat_mode(directory), 0o700)
        self.assertEqual(stat_mode(directory / 'key.pem'), 0o600)
        self.assertEqual(stat_mode(directory / 'state.json'), 0o600)
        for path in Path(self.home).rglob('*'):
            if path.is_file():
                self.assertNotIn(req.token, path.read_text(errors='replace'))
        self.assertEqual(self.audit()[-1]['event'], 'request')

    def test_c02_multi_field_request(self):
        req = self.request('mail/demo', '--purpose', '每天早上发天气提醒邮件', '--field', 'username', '--field', 'password')
        self.assertEqual(req.returncode, 0, req.stdout)
        self.assertEqual((req.json['type'], req.json['fields']), ('fields', ['username', 'password']))
        self.assertEqual(json.loads(self.row(req.rid)['fields']), ['username', 'password'])

    def test_c03_replace_fields_changed(self):
        self.seed('demo/library', {'fields': {'card': USER, 'pin': PASS}})
        req = self.request('demo/library', '--purpose', '借书', '--replace', '--field', 'card', '--field', 'phone')
        self.assertEqual(req.returncode, 0, req.stdout)
        self.assertEqual((req.json['action'], req.json['old_fields'], req.json['warning']), ('replace', ['card', 'pin'], 'FIELDS_CHANGED'))
        self.assertEqual(json.loads(self.row(req.rid)['old_fields']), ['card', 'pin'])
        self.assertEqual(self.row(req.rid)['action'], 'replace')

    def test_c04_already_exists_and_missing_replace_target(self):
        self.seed('demo/note', {'value': NOTE})
        req = self.request('demo/note', '--purpose', '提醒开会')
        self.assertEqual((req.returncode, req.json['error']), (4, 'ALREADY_EXISTS'))
        self.assertIsNone(self.db().execute('SELECT 1 FROM requests').fetchone())
        req = self.request('demo/other', '--purpose', '提醒开会', '--replace')
        self.assertEqual(req.returncode, 0)
        self.assertEqual((req.json['action'], req.json['note']), ('add', 'REPLACE_TARGET_MISSING'))

    def test_c05_request_in_progress(self):
        first = self.request('demo/note', '--purpose', '提醒开会')
        second = self.request('demo/note', '--purpose', '提醒开会')
        self.assertEqual((second.returncode, second.json['error'], second.json['request_id']), (4, 'REQUEST_IN_PROGRESS', first.rid))
        conn = self.db()
        conn.execute('UPDATE requests SET created_at = created_at - 700, expires_at = expires_at - 700')
        conn.commit()
        conn.close()
        third = self.request('demo/note', '--purpose', '提醒开会')
        self.assertEqual(third.returncode, 0, third.stdout)
        self.assertEqual(self.row(first.rid)['status'], 'expired')

    def test_c06_bad_fields_names_ttl(self):
        cases = [(['demo/x', '--field', 'only'], 'BAD_FIELD'),
                 (['demo/x', '--field', 'a', '--field', 'a'], 'BAD_FIELD'),
                 (['demo/x', '--field', 'Card', '--field', 'pin'], 'BAD_FIELD'),
                 (['demo/x'] + sum([['--field', 'f%d' % i] for i in range(11)], []), 'BAD_FIELD'),
                 (['note'], 'BAD_NAME'),
                 (['demo/x', '--ttl', '4'], 'BAD_ARGS'),
                 (['demo/x', '--ttl', '31'], 'BAD_ARGS')]
        for args, code in cases:
            req = self.request(*args, '--purpose', '提醒开会')
            self.assertEqual((req.returncode, req.json['error']), (2, code), args)
        req = self.request('demo/x', '--purpose', '')
        self.assertEqual(req.returncode, 2)
        self.assertIsNone(self.db().execute('SELECT 1 FROM requests').fetchone())
        for name, ttl in (('demo/five', '5'), ('demo/thirty', '30')):
            req = self.request(name, '--purpose', '提醒开会', '--ttl', ttl)
            self.assertEqual(req.returncode, 0)
            row = self.row(req.rid)
            self.assertEqual(row['expires_at'] - row['created_at'], int(ttl) * 60)

    # C07-C11: claimer ---------------------------------------------------------
    def test_c07_poller_saves_then_clears_cloud(self):
        req = self.request('demo/note', '--purpose', '提醒开会', poller=True)
        self.browser_submit(req, value=NOTE)
        done = self.cli('wait', req.rid, '--timeout', '30')
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertEqual((done.json['status'], done.json['refs']), ('saved', ['vault:demo/note']))
        self.assertEqual(self.item('demo/note'), {'version': 1, 'type': 'single', 'value': NOTE})
        row = self.row(req.rid)
        self.assertEqual((row['status'], row['ciphertext'], row['wrapped_key'], row['iv']), ('done', None, None, None))
        self.assertFalse((Path(self.home) / 'requests' / req.rid / 'key.pem').exists())
        meta = json.loads((Path(self.home) / 'secrets' / '.meta' / 'demo' / 'note.json').read_text())
        self.assertEqual((meta['source'], meta['purpose']), (req.rid, '提醒开会'))
        self.assertIn('saved', [a['event'] for a in self.audit()])
        self.assert_no_values()

    def test_c08_bad_envelopes_never_delete_cloud(self):
        cases = [
            ('mail/a', {'fields': {'username': USER}}, 'FIELDS_MISMATCH'),
            ('mail/b', {'fields': {'username': USER, 'password': PASS, 'phone': PHONE}}, 'FIELDS_MISMATCH'),
            ('mail/c', {'fields': {'username': USER, 'password': ''}}, 'FIELDS_MISMATCH'),
            ('mail/d', {'value': USER}, 'FIELDS_MISMATCH'),
            ('mail/e', {'request_id': 'r_AAAAAAAAAAAAAAAA', 'fields': {'username': USER, 'password': PASS}}, 'BINDING'),
            ('mail/f', {'name': 'mail/other', 'fields': {'username': USER, 'password': PASS}}, 'BINDING'),
            ('mail/g', {'action': 'replace', 'fields': {'username': USER, 'password': PASS}}, 'BINDING'),
            ('mail/h', 'garbage', 'DECRYPT'),
        ]
        for name, override, code in cases:
            req = self.request(name, '--purpose', '每天早上发天气提醒邮件', '--field', 'username', '--field', 'password')
            if override == 'garbage':
                conn = self.db()
                conn.execute(SQL['submit'], (req.rid, digest(req.token), b64(os.urandom(64)), b64(os.urandom(384)), b64(os.urandom(12)), 0))
                conn.commit()
                conn.close()
            else:
                self.browser_submit(req, **override)
            res = self.cli('resume', req.rid)
            self.assertEqual((res.json['status'], res.json.get('error')), ('failed', code), name)
            row = self.row(req.rid)
            self.assertEqual(row['status'], 'submitted', name)
            self.assertIsNotNone(row['ciphertext'], name)
            self.assertFalse((Path(self.home) / 'secrets' / (name + '.json')).exists(), name)
            self.assertTrue((Path(self.home) / 'requests' / req.rid / 'key.pem').exists(), name)
            st = self.cli('status', req.rid)
            self.assertEqual((st.json['status'], st.json['error']), ('failed', code))
        self.assert_no_values()

    def test_c09_single_rejects_fields_and_replace_requires_confirm(self):
        req = self.request('demo/note', '--purpose', '提醒开会')
        self.browser_submit(req, fields={'username': USER, 'password': PASS})
        self.assertEqual(self.cli('resume', req.rid).json['error'], 'FIELDS_MISMATCH')
        self.seed('demo/memo', {'value': NOTE})
        req = self.request('demo/memo', '--purpose', '提醒开会', '--replace')
        # Bypass the Worker check to prove the local claimer also refuses an unconfirmed replace.
        conn = self.db()
        ciphertext, wrapped, iv = encrypt_for(self.row(req.rid)['public_jwk'], {'request_id': req.rid, 'name': 'demo/memo',
                                              'action': 'replace', 'confirm_replace': False, 'value': NOTE2})
        conn.execute("UPDATE requests SET status='submitted', submitted_at=unixepoch(), ciphertext=?, wrapped_key=?, iv=?, confirm_replace=0 WHERE id=?",
                     (ciphertext, wrapped, iv, req.rid))
        conn.commit()
        conn.close()
        self.assertEqual(self.cli('resume', req.rid).json['error'], 'BINDING')
        self.assertEqual(self.item('demo/memo')['value'], NOTE)

    def test_c10_write_failure_keeps_cloud_then_resume(self):
        req = self.request('demo/note', '--purpose', '提醒开会')
        self.browser_submit(req, value=NOTE)
        # A regular file where the item's parent directory should be makes the local write fail.
        blocker = Path(self.home) / 'secrets' / 'demo'
        blocker.parent.mkdir(parents=True, exist_ok=True)
        blocker.write_text('')
        res = self.cli('resume', req.rid)
        self.assertEqual((res.returncode, res.json['status'], res.json['error']), (0, 'failed', 'WRITE'))
        self.assertEqual(self.row(req.rid)['status'], 'submitted')
        self.assertIsNotNone(self.row(req.rid)['ciphertext'])
        blocker.unlink()
        res = self.cli('resume', req.rid)
        self.assertEqual(res.json['status'], 'saved', res.stdout)
        self.assertEqual(self.item('demo/note')['value'], NOTE)
        self.assertEqual(self.row(req.rid)['status'], 'done')

    def test_c11_cloud_cleared_only_after_write(self):
        """In-process: record the order of the local write and the cloud cleanup."""
        old_root = vault.ROOT
        vault.ROOT = Path(self.home)
        os.environ['VAULT_D1_SQLITE'] = self.dbpath
        try:
            req = self.request('demo/note', '--purpose', '提醒开会')
            self.browser_submit(req, value=NOTE)
            events = []
            real = vault.SqliteD1(self.dbpath)
            item_file = Path(self.home) / 'secrets' / 'demo' / 'note.json'

            class Recorder:
                fail_cleanup = False

                def query(self, sql, params=()):
                    if "status = 'done'" in sql:
                        events.append(('cleanup', item_file.exists()))
                        if Recorder.fail_cleanup:
                            raise vault.VaultError('offline')
                    return real.query(sql, params)
            st = vault.poll_once(Recorder(), req.rid, claim=True)
            self.assertEqual(st['status'], 'saved')
            self.assertEqual(events, [('cleanup', True)])
            # Cleanup failure after a successful write: saved + CLOUD_CLEANUP_PENDING.
            req2 = self.request('demo/memo', '--purpose', '提醒开会')
            self.browser_submit(req2, value=NOTE2)
            Recorder.fail_cleanup = True
            item_file = Path(self.home) / 'secrets' / 'demo' / 'memo.json'
            old_sleep, vault.time.sleep = vault.time.sleep, lambda s: None
            try:
                st = vault.poll_once(Recorder(), req2.rid, claim=True)
            finally:
                vault.time.sleep = old_sleep
            self.assertEqual(st['status'], 'saved')
            self.assertEqual(vault.status_payload(st)['warning'], 'CLOUD_CLEANUP_PENDING')
            self.assertEqual(events[-3:], [('cleanup', True)] * 3)
            self.assertEqual(self.row(req2.rid)['status'], 'submitted')
            Recorder.fail_cleanup = False
            st = vault.poll_once(Recorder(), req2.rid, claim=True)
            self.assertNotIn('warning', vault.status_payload(st))
            self.assertEqual(self.row(req2.rid)['status'], 'done')
        finally:
            vault.ROOT = old_root
            os.environ.pop('VAULT_D1_SQLITE', None)

    def test_c12_replace_with_changed_fields(self):
        self.seed('demo/library', {'fields': {'card': USER, 'pin': PASS}})
        old = vault.ROOT
        vault.ROOT = Path(self.home)
        try:
            vault.update_meta('demo/library', allow_cmds=['python3'])
        finally:
            vault.ROOT = old
        req = self.request('demo/library', '--purpose', '借书', '--replace', '--field', 'card', '--field', 'phone')
        self.browser_submit(req, fields={'card': NOTE2, 'phone': PHONE})
        res = self.cli('resume', req.rid)
        self.assertEqual(res.json['status'], 'saved', res.stdout)
        self.assertEqual(res.json['refs'], ['vault:demo/library:card', 'vault:demo/library:phone'])
        self.assertEqual(self.item('demo/library')['fields'], {'card': NOTE2, 'phone': PHONE})
        meta = json.loads((Path(self.home) / 'secrets' / '.meta' / 'demo' / 'library.json').read_text())
        self.assertEqual((meta['fields'], meta['allow_cmds']), (['card', 'phone'], ['python3']))

    def test_c13_conflict_when_target_appears(self):
        req = self.request('demo/note', '--purpose', '提醒开会')
        self.seed('demo/note', {'value': NOTE2})
        self.browser_submit(req, value=NOTE)
        res = self.cli('resume', req.rid)
        self.assertEqual((res.json['status'], res.json['error']), ('failed', 'CONFLICT'))
        self.assertEqual(self.item('demo/note')['value'], NOTE2)
        self.assertIsNotNone(self.row(req.rid)['ciphertext'])

    # C14-C18: status / wait / cancel / resume -----------------------------------
    def test_c14_cancel(self):
        req = self.request('demo/note', '--purpose', '提醒开会')
        res = self.cli('cancel', req.rid)
        self.assertEqual((res.returncode, res.json['status']), (0, 'cancelled'))
        self.assertEqual(self.row(req.rid)['status'], 'cancelled')
        self.assertFalse((Path(self.home) / 'requests' / req.rid / 'key.pem').exists())
        conn = self.db()
        self.assertIsNone(conn.execute(SQL['view'], (req.rid, digest(req.token))).fetchone())
        conn.close()
        again = self.cli('cancel', req.rid)
        self.assertEqual((again.returncode, again.json['error']), (5, 'ALREADY_FINISHED'))
        self.assertIn('cancelled', [a['event'] for a in self.audit()])

    def test_c15_status_reflects_remote_and_wait(self):
        req = self.request('demo/note', '--purpose', '提醒开会')
        st = self.cli('status', req.rid)
        self.assertEqual((st.returncode, st.json['status'], st.json['claimer']), (0, 'pending', 'stopped'))
        timeout = self.cli('wait', req.rid, '--timeout', '1')
        self.assertEqual((timeout.returncode, timeout.json['error'], timeout.json['status']), (5, 'WAIT_TIMEOUT', 'pending'))
        conn = self.db()
        for _ in range(5):
            conn.execute(SQL['fail'], (req.rid,))
        conn.commit()
        conn.close()
        locked = self.cli('wait', req.rid, '--timeout', '5')
        self.assertEqual((locked.returncode, locked.json['status'], locked.json['error']), (5, 'locked', 'LOCKED'))
        self.assertFalse((Path(self.home) / 'requests' / req.rid / 'key.pem').exists())
        req2 = self.request('demo/memo', '--purpose', '提醒开会')
        conn = self.db()
        conn.execute("UPDATE requests SET status='expired' WHERE id=?", (req2.rid,))
        conn.commit()
        conn.close()
        self.assertEqual(self.cli('status', req2.rid).json['status'], 'expired')
        self.assertEqual(self.cli('resume', req2.rid).json['error'], 'EXPIRED')
        unknown = self.cli('status', 'r_AAAAAAAAAAAAAAAA')
        self.assertEqual((unknown.returncode, unknown.json['error']), (3, 'NOT_FOUND'))
        self.assertEqual(self.cli('status', '../x').returncode, 2)

    def test_c16_resume_after_claimer_stopped(self):
        req = self.request('mail/demo', '--purpose', '每天早上发天气提醒邮件', '--field', 'username', '--field', 'password')
        self.browser_submit(req, fields={'username': USER, 'password': PASS})
        st = self.cli('status', req.rid)
        self.assertEqual((st.json['status'], st.json['claimer']), ('submitted', 'stopped'))
        res = self.cli('resume', req.rid, poller=True)
        self.assertEqual(res.json['status'], 'saved')
        self.assertEqual(self.item('mail/demo')['fields'], {'username': USER, 'password': PASS})
        run = self.cli('run', '--json', '--env', 'U=mail/demo:username', '--', sys.executable, '-c', 'import os;print(os.environ["U"])')
        self.assertEqual(run.json['stdout'], '[REDACTED:mail/demo:username]\n')
        self.assert_no_values()

    def test_c17_request_wait_flag(self):
        proc = subprocess.Popen([sys.executable, str(VAULT), 'request', 'demo/note', '--purpose', '提醒开会', '--wait', '--timeout', '30'],
                                env=self.env(poller=True), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        first = json.loads(proc.stdout.readline())
        rid, token = first['link'].split('#', 1)[1].split('.', 1)
        req = type('Req', (), {'rid': rid, 'token': token})()
        self.browser_submit(req, value=NOTE)
        rest, _ = proc.communicate(timeout=40)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(json.loads(rest.strip().splitlines()[-1])['status'], 'saved')

    def test_c18_network_error_and_status_requires_id(self):
        bad = os.path.join(self.tmp, 'missing-dir', 'd1.sqlite')
        res = self.cli('request', 'demo/note', '--purpose', '提醒开会', VAULT_D1_SQLITE=bad)
        self.assertEqual((res.returncode, res.json['error']), (7, 'NETWORK'))
        self.assertFalse((Path(self.home) / 'requests').exists() and any((Path(self.home) / 'requests').iterdir()))
        # Stage 3: the legacy no-argument status is gone; a request ID is required.
        st = self.cli('status')
        self.assertEqual((st.returncode, st.json['ok'], st.json['error']), (2, False, 'BAD_ARGS'))

    def test_c21_requester_defaults(self):
        roster = os.path.join(self.tmp, 'roster.md')
        with open(roster, 'w', encoding='utf-8') as f:
            f.write('| 名字 | 会话ID | 角色 |\n|---|---|---|\n| 张良 | test-session | 前台 |\n| 韩信 | other-session | 前台 |\n')
        cases = [
            ({'VAULT_REQUESTER': '萧何', 'VAULT_ROSTER': roster}, (), '萧何'),        # env wins
            ({'VAULT_ROSTER': roster}, (), '张良'),                                    # roster by PI_SESSION_ID
            ({'VAULT_ROSTER': roster, 'PI_SESSION_ID': 'abcdef0123456789', 'PI_SESSION_NAME': '整理书架'}, (), '整理书架'),
            ({'VAULT_ROSTER': roster, 'PI_SESSION_ID': 'abcdef0123456789'}, (), 'abcdef01'),  # first 8 chars
            ({'VAULT_ROSTER': os.path.join(self.tmp, 'no-roster.md')}, (), 'test-ses'),
            ({'VAULT_REQUESTER': '萧何', 'VAULT_ROSTER': roster}, ('--requester', '测试机器人'), '测试机器人'),
        ]
        for i, (extra, args, want) in enumerate(cases):
            name = f'demo/who{i}'
            res = self.cli('request', name, '--purpose', '提醒开会', *args, **extra)
            self.assertEqual(res.returncode, 0, res.stdout)
            rid = res.json['link'].split('#', 1)[1].split('.', 1)[0]
            self.assertEqual(self.row(rid)['requester'], want, extra)

    def test_c19_gc_drops_keys_after_claim_window(self):
        req = self.request('demo/note', '--purpose', '提醒开会')
        state = Path(self.home) / 'requests' / req.rid / 'state.json'
        data = json.loads(state.read_text())
        data['expires_at'] -= 2000
        state.write_text(json.dumps(data))
        res = self.cli('gc')
        self.assertGreaterEqual(res.json['removed'], 1)
        self.assertFalse((Path(self.home) / 'requests' / req.rid / 'key.pem').exists())
        self.assertEqual(json.loads(state.read_text())['status'], 'expired')

    def test_c20_no_claim_endpoint_and_no_read_command(self):
        source = (PROJECT / 'worker' / 'index.ts').read_text()
        import re
        routes = re.findall(r'app\.(?:get|post|put|delete|all)\("(/api/r[^"]*)"', source)
        self.assertEqual(sorted(routes), ['/api/r/submit', '/api/r/view'])
        self.assertNotIn('ciphertext', SQL['view'])
        for cmd in ('get', 'show', 'export', 'set', 'claim-request'):
            self.assertNotEqual(self.cli(cmd, 'demo/note').returncode, 0)


def stat_mode(path):
    return os.stat(path).st_mode & 0o777


if __name__ == '__main__':
    unittest.main()
