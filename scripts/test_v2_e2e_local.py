"""V2 stage-2 end-to-end test against `wrangler dev --local` (docs/保险箱工具方案-V2.md §10.3).

Starts the real Worker on an isolated, temporary local D1 (`--persist-to`), applies
all migrations locally, and drives the full flow: `vault request` → page/API view →
browser-equivalent encryption and submit → background claimer → saved locally →
cloud ciphertext cleared. Never touches production: no remote D1, no deploy.
The CLI reads the same local D1 file through VAULT_D1_SQLITE.

Run: python3 scripts/test_v2_e2e_local.py -v     (needs `npm ci`; builds dist first)
"""
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from urllib import error, request

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
sys.path.insert(0, str(HERE))
from test_v2_request import (NOTE, NOTE2, USER, PASS, PHONE, VALUES, SQL, digest,  # noqa: E402
                             encrypt_for, b64)

STATE = {}


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def setUpModule():
    tmp = tempfile.mkdtemp(prefix='vault-e2e-')
    persist = os.path.join(tmp, 'wrangler-state')
    env = {k: v for k, v in os.environ.items() if not k.startswith('CLOUDFLARE_')}
    env['WRANGLER_SEND_METRICS'] = 'false'
    subprocess.run(['npm', 'run', 'build'], cwd=PROJECT, env=env, check=True, capture_output=True)
    subprocess.run(['npx', 'wrangler', 'd1', 'migrations', 'apply', 'kevins-vault', '--local', '--persist-to', persist],
                   cwd=PROJECT, env=env, check=True, capture_output=True, input=b'y\n')
    files = [p for p in Path(persist).rglob('*.sqlite') if 'D1DatabaseObject' in str(p) and p.name != 'metadata.sqlite']
    assert len(files) == 1, files
    port = free_port()
    log = open(os.path.join(tmp, 'wrangler.log'), 'wb')
    proc = subprocess.Popen(['npx', 'wrangler', 'dev', '--local', '--port', str(port), '--persist-to', persist,
                             '--test-scheduled'], cwd=PROJECT, env=env, stdout=log, stderr=subprocess.STDOUT,
                            stdin=subprocess.DEVNULL, start_new_session=True)
    base = f'http://localhost:{port}'
    deadline = time.time() + 120
    while time.time() < deadline:
        try:
            with request.urlopen(base + '/', timeout=2) as resp:
                if resp.status == 200:
                    break
        except OSError:
            time.sleep(0.5)
    else:
        raise RuntimeError('wrangler dev did not start; see ' + log.name)
    STATE.update(tmp=tmp, proc=proc, base=base, db=str(files[0]), home=os.path.join(tmp, 'home'), log=log)


def tearDownModule():
    proc = STATE.get('proc')
    if proc:
        try:
            os.killpg(proc.pid, 15)
            proc.wait(timeout=20)
        except Exception:
            os.killpg(proc.pid, 9)
    subprocess.run(['pkill', '-f', STATE.get('home', '/nonexistent')], capture_output=True)
    shutil.rmtree(STATE.get('tmp', '/nonexistent-dir'), ignore_errors=True)


def http(method, path, body=None, raw=None, headers=None):
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    req = request.Request(STATE['base'] + path, data=data, method=method,
                          headers={'Content-Type': 'application/json', **(headers or {})})
    try:
        with request.urlopen(req, timeout=20) as resp:
            return resp.status, resp.headers, resp.read()
    except error.HTTPError as exc:
        return exc.code, exc.headers, exc.read()


def jbody(result):
    return json.loads(result[2] or b'null')


class E2E(unittest.TestCase):
    outputs = []

    def setUp(self):
        self.sql('DELETE FROM submission_limits')

    def sql(self, statement, params=()):
        conn = sqlite3.connect(STATE['db'], timeout=15)
        try:
            cur = conn.execute(statement, params)
            rows = cur.fetchall()
            conn.commit()
            return rows
        finally:
            conn.close()

    def cli(self, *args):
        env = {k: v for k, v in os.environ.items() if not k.startswith('CLOUDFLARE_')}
        env.update(VAULT_HOME=STATE['home'], VAULT_D1_SQLITE=STATE['db'], VAULT_BASE_URL=STATE['base'],
                   VAULT_POLL_INTERVAL='0.3', PI_SESSION_ID='e2e-session')
        proc = subprocess.run([sys.executable, str(HERE / 'vault.py'), *args], env=env, capture_output=True,
                              text=True, timeout=90, stdin=subprocess.DEVNULL)
        E2E.outputs.append(proc.stdout + proc.stderr)
        lines = [l for l in proc.stdout.splitlines() if l.strip()]
        proc.json = json.loads(lines[-1]) if lines else None
        return proc

    def new_request(self, *args):
        proc = self.cli('request', *args)
        self.assertEqual(proc.returncode, 0, proc.stdout)
        link = proc.json['link']
        self.assertTrue(link.startswith(STATE['base'] + '/r#'), link)
        rid, token = link.split('#', 1)[1].split('.', 1)
        return proc.json, rid, token

    def view(self, rid, token):
        return http('POST', '/api/r/view', {'request_id': rid, 'entry_token': token})

    def submit(self, rid, token, view, secret, confirm=None):
        confirm = view['action'] == 'replace' if confirm is None else confirm
        payload = {'request_id': rid, 'name': view['name'], 'action': view['action'], 'confirm_replace': confirm}
        payload.update(secret)
        ciphertext, wrapped, iv = encrypt_for(json.dumps(view['public_jwk']), payload)
        return http('POST', '/api/r/submit', {'request_id': rid, 'entry_token': token, 'ciphertext': ciphertext,
                                              'wrappedKey': wrapped, 'iv': iv, 'confirm_replace': confirm})

    def item(self, name):
        return json.loads((Path(STATE['home']) / 'secrets' / (name + '.json')).read_text())

    def wait_saved(self, rid):
        done = self.cli('wait', rid, '--timeout', '60')
        self.assertEqual((done.returncode, done.json['status']), (0, 'saved'), done.stdout)
        row = self.sql('SELECT status, ciphertext, wrapped_key, iv FROM requests WHERE id = ?', (rid,))[0]
        self.assertEqual(row, ('done', None, None, None))
        return done.json

    def test_e01_note_add_then_link_dead(self):
        out, rid, token = self.new_request('demo/note', '--purpose', '提醒开会', '--requester', '端到端测试')
        status, headers, body = http('GET', '/r')
        self.assertEqual(status, 200)
        self.assertIn(b'<div id="root">', body)
        self.assertIn('no-store', headers['Cache-Control'])
        self.assertIn("frame-ancestors 'none'", headers['Content-Security-Policy'])
        res = self.view(rid, token)
        self.assertEqual(res[0], 200)
        view = jbody(res)
        self.assertEqual({k: view[k] for k in ('name', 'type', 'fields', 'old_fields', 'purpose', 'action', 'requester')},
                         {'name': 'demo/note', 'type': 'single', 'fields': None, 'old_fields': None,
                          'purpose': '提醒开会', 'action': 'add', 'requester': '端到端测试'})
        self.assertTrue(500 <= view['expires_in'] <= 600)
        self.assertEqual(self.view(rid, token)[0], 200)            # viewing does not consume the link
        res = self.submit(rid, token, view, {'value': NOTE})
        self.assertEqual((res[0], jbody(res)), (201, {'status': 'submitted'}))
        self.assertEqual(self.wait_saved(rid)['refs'], ['vault:demo/note'])
        self.assertEqual(self.item('demo/note')['value'], NOTE)
        # one-time: link is dead after the successful submit
        self.assertEqual((self.view(rid, token)[0], jbody(self.view(rid, token))), (404, {'error': 'unavailable'}))
        self.assertEqual(self.submit(rid, token, view, {'value': NOTE2})[0], 404)
        self.assertEqual(self.item('demo/note')['value'], NOTE)

    def test_e02_note_replace_needs_confirm(self):
        if not (Path(STATE['home']) / 'secrets' / 'demo' / 'note.json').exists():
            self.test_e01_note_add_then_link_dead()
        out, rid, token = self.new_request('demo/note', '--purpose', '提醒买菜', '--replace')
        view = jbody(self.view(rid, token))
        self.assertEqual(view['action'], 'replace')
        self.assertEqual(self.submit(rid, token, view, {'value': NOTE2}, confirm=False)[0], 403)
        self.assertEqual(self.sql('SELECT status, attempts FROM requests WHERE id = ?', (rid,))[0], ('pending', 0))
        self.assertEqual(self.submit(rid, token, view, {'value': NOTE2}, confirm=True)[0], 201)
        self.wait_saved(rid)
        self.assertEqual(self.item('demo/note')['value'], NOTE2)

    def test_e03_library_fields_add_and_replace(self):
        out, rid, token = self.new_request('demo/library', '--purpose', '借书', '--field', 'card', '--field', 'pin')
        view = jbody(self.view(rid, token))
        self.assertEqual((view['type'], view['fields']), ('fields', ['card', 'pin']))
        self.assertEqual(self.submit(rid, token, view, {'fields': {'card': USER, 'pin': PASS}})[0], 201)
        self.assertEqual(self.wait_saved(rid)['refs'], ['vault:demo/library:card', 'vault:demo/library:pin'])
        self.assertEqual(self.item('demo/library')['fields'], {'card': USER, 'pin': PASS})
        out, rid, token = self.new_request('demo/library', '--purpose', '借书', '--replace', '--field', 'card', '--field', 'phone')
        self.assertEqual((out['old_fields'], out['warning']), (['card', 'pin'], 'FIELDS_CHANGED'))
        view = jbody(self.view(rid, token))
        self.assertEqual((view['action'], view['old_fields'], view['fields']), ('replace', ['card', 'pin'], ['card', 'phone']))
        self.assertEqual(self.submit(rid, token, view, {'fields': {'card': NOTE, 'phone': PHONE}})[0], 201)
        self.wait_saved(rid)
        self.assertEqual(self.item('demo/library')['fields'], {'card': NOTE, 'phone': PHONE})
        run = self.cli('run', '--json', '--env', 'P=demo/library:phone', '--', sys.executable, '-c', 'import os;print(os.environ["P"])')
        self.assertEqual(run.json['stdout'], '[REDACTED:demo/library:phone]\n')

    def test_e04_missing_field_rejected_locally_cloud_kept(self):
        out, rid, token = self.new_request('mail/demo', '--purpose', '每天早上发天气提醒邮件', '--field', 'username', '--field', 'password')
        view = jbody(self.view(rid, token))
        self.assertEqual(self.submit(rid, token, view, {'fields': {'username': USER}})[0], 201)
        done = self.cli('wait', rid, '--timeout', '60')
        self.assertEqual((done.json['status'], done.json['error']), ('failed', 'FIELDS_MISMATCH'))
        self.assertEqual(self.sql('SELECT status, ciphertext IS NOT NULL FROM requests WHERE id = ?', (rid,))[0], ('submitted', 1))
        self.assertFalse((Path(STATE['home']) / 'secrets' / 'mail' / 'demo.json').exists())
        # still "submitted" in the cloud: a second submit with the same link is a 409
        self.assertEqual(self.submit(rid, token, view, {'fields': {'username': USER, 'password': PASS}})[0], 409)
        self.assertEqual(self.cli('cancel', rid).json['status'], 'cancelled')
        self.assertEqual(self.sql('SELECT status, ciphertext FROM requests WHERE id = ?', (rid,))[0], ('cancelled', None))

    def test_e05_wrong_token_locks_after_five(self):
        out, rid, token = self.new_request('demo/locked', '--purpose', '提醒开会')
        wrong = ('A' if token[0] != 'A' else 'B') + token[1:]
        for _ in range(5):
            self.assertEqual(self.view(rid, wrong)[0], 404)
        self.assertEqual(self.view(rid, token)[0], 404)
        self.assertEqual(self.sql('SELECT status, attempts FROM requests WHERE id = ?', (rid,))[0], ('locked', 5))
        done = self.cli('wait', rid, '--timeout', '30')
        self.assertEqual((done.returncode, done.json['status']), (5, 'locked'))

    def test_e06_cancel_kills_link(self):
        out, rid, token = self.new_request('demo/cancel', '--purpose', '提醒开会')
        self.assertEqual(self.cli('cancel', rid).json['status'], 'cancelled')
        self.assertEqual(self.view(rid, token)[0], 404)

    def test_e07_envelope_validation_and_no_claim_endpoint(self):
        out, rid, token = self.new_request('demo/envelope', '--purpose', '提醒开会')
        view = jbody(self.view(rid, token))
        good = {'request_id': rid, 'entry_token': token, 'ciphertext': b64(b'x' * 40), 'wrappedKey': b64(b'k' * 384),
                'iv': b64(b'i' * 12), 'confirm_replace': False}
        self.assertEqual(http('POST', '/api/r/submit', dict(good, extra='x'))[0], 400)
        self.assertEqual(http('POST', '/api/r/submit', dict(good, iv=b64(b'i' * 11)))[0], 400)
        self.assertEqual(http('POST', '/api/r/submit', dict(good, confirm_replace='yes'))[0], 400)
        self.assertEqual(http('POST', '/api/r/submit', raw=b'{' + b' ' * 70000 + b'}')[0], 413)
        self.assertEqual(http('POST', '/api/r/submit', dict(good, ciphertext=b64(b'x' * 46000)))[0], 413)
        self.assertEqual(http('POST', '/api/r/view', raw=b'a=b', headers={'Content-Type': 'text/plain'})[0], 415)
        for path in ('/api/r/claim', '/api/r/' + rid, '/api/r/read'):
            self.assertEqual(http('GET', path)[0], 404)
            self.assertEqual(http('POST', path, {'request_id': rid, 'entry_token': token})[0], 404)
        self.assertEqual(self.sql('SELECT status FROM requests WHERE id = ?', (rid,))[0], ('pending',))
        self.assertEqual(self.cli('cancel', rid).returncode, 0)

    def test_e08_cron_expires(self):
        out, rid, token = self.new_request('demo/cron', '--purpose', '提醒开会', '--ttl', '5')
        self.sql('UPDATE requests SET created_at = created_at - 400, expires_at = expires_at - 400 WHERE id = ?', (rid,))
        status, _, _ = http('GET', '/__scheduled?cron=*/5+*+*+*+*')
        self.assertEqual(status, 200)
        self.assertEqual(self.sql('SELECT status FROM requests WHERE id = ?', (rid,))[0], ('expired',))
        self.assertEqual(self.cli('status', rid).json['status'], 'expired')

    def test_e09_rate_limit(self):
        codes = [self.view('r_AAAAAAAAAAAAAAAA', 'A' * 43)[0] for _ in range(22)]
        self.assertEqual(codes[:20], [404] * 20)
        self.assertEqual(codes[-1], 429)

    def test_e10_legacy_endpoints_gone(self):
        # Stage 3: even with an "active" legacy vault and a stored legacy submission, the old
        # endpoints answer 410 for every method and leave the old tables untouched.
        receipt = 'R' * 43
        self.sql("UPDATE vault_state SET public_jwk = '{}', session_id = 's', active_until = unixepoch() + 600 WHERE id = 1")
        self.sql("INSERT INTO submissions (receipt, ciphertext, wrapped_key, iv, expires_at) VALUES (?, 'c', 'w', 'i', unixepoch() + 600)",
                 (receipt,))
        try:
            for method, path in (('GET', '/api/key'), ('POST', '/api/key'), ('POST', '/api/submit'), ('GET', '/api/submit'),
                                 ('GET', '/api/claim/' + receipt), ('POST', '/api/claim/' + receipt), ('GET', '/api/claim')):
                status, headers, body = http(method, path, {'receipt': receipt} if method == 'POST' else None)
                self.assertEqual(status, 410, (method, path))
                self.assertEqual(json.loads(body)['error'], 'gone')
                self.assertEqual(headers.get('Cache-Control'), 'no-store, max-age=0')
            self.assertEqual(self.sql('SELECT count(*) FROM submissions WHERE receipt = ?', (receipt,))[0], (1,))
            self.assertEqual(http('GET', '/api/other')[0], 404)
            status, _, body = http('GET', '/')
            self.assertEqual(status, 200)
            self.assertIn(b'<div id="root">', body)
        finally:
            self.sql('DELETE FROM submissions WHERE receipt = ?', (receipt,))
            self.sql('UPDATE vault_state SET public_jwk = NULL, session_id = NULL, active_until = 0 WHERE id = 1')

    def test_e99_no_values_leaked(self):
        blobs = list(E2E.outputs)
        for path in Path(STATE['home']).rglob('*'):
            if path.is_file() and path.relative_to(STATE['home']).parts[0] != 'secrets':
                blobs.append(path.read_text(errors='replace'))
        blobs.append(Path(STATE['log'].name).read_text(errors='replace'))
        for row in self.sql('SELECT name, fields, old_fields, purpose, requester, entry_digest FROM requests'):
            blobs.append(json.dumps(row, ensure_ascii=False))
        for blob in blobs:
            for value in VALUES:
                self.assertNotIn(value, blob)


if __name__ == '__main__':
    unittest.main()
