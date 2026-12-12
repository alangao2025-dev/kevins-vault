"""V2 stage-3 tests: the legacy open/issue/claim flow is retired (docs/保险箱工具方案-V2.md §10).

Offline checks only (no network): legacy CLI commands no longer exist, `status`
requires a request ID, the legacy code paths/name rule are gone from vault.py, the
Worker answers 410 on the legacy endpoints and the root page has no entry form.
The live 410 answers are covered in test_v2_e2e_local.py and e2e/vault.spec.ts.
Run: python3 scripts/test_stage3_retire.py -v
"""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
VAULT = HERE / 'vault.py'
sys.path.insert(0, str(HERE))
import vault  # noqa: E402


class Retired(unittest.TestCase):
    def cli(self, *args):
        with tempfile.TemporaryDirectory() as home:
            env = {k: v for k, v in os.environ.items() if not k.startswith('CLOUDFLARE_')}
            env.update(VAULT_HOME=home, VAULT_NO_POLLER='1', VAULT_D1_SQLITE=os.path.join(home, 'none', 'd1.sqlite'))
            proc = subprocess.run([sys.executable, str(VAULT), *args], env=env, stdin=subprocess.DEVNULL,
                                  capture_output=True, text=True, timeout=60)
            # A legacy command must not create any local key or legacy secret file.
            self.assertFalse((Path(home) / 'private.pem').exists())
            self.assertFalse(list(Path(home).rglob('*.secret')))
        proc.json = json.loads(proc.stdout.strip().splitlines()[-1]) if proc.stdout.strip() else None
        return proc

    def test_r01_legacy_commands_do_not_exist(self):
        cases = [('open',), ('close',), ('issue', 'daily-note', 'add'), ('reissue', 'daily-note', 'add'),
                 ('claim', 'A' * 43, 'daily-note', 'add'), ('issue', 'demo/note', 'modify', '--approve-existing')]
        for args in cases:
            p = self.cli(*args)
            self.assertEqual((p.returncode, p.json['ok'], p.json['error']), (2, False, 'BAD_ARGS'), args)
            self.assertIn('未知命令', p.json['message'])
        help_ = self.cli('help').json
        self.assertNotIn('legacy_commands', help_)
        for name in ('open', 'close', 'issue', 'reissue', 'claim'):
            self.assertNotIn(name, help_['commands'])

    def test_r02_status_without_request_id_is_bad_args(self):
        p = self.cli('status')
        self.assertEqual((p.returncode, p.json['ok'], p.json['error']), (2, False, 'BAD_ARGS'))
        self.assertIn('request_id', p.json['message'])
        self.assertEqual(p.stderr, '')

    def test_r03_legacy_code_and_name_rule_removed(self):
        for attr in ('open_vault', 'close_vault', 'issue', 'claim', 'check_target', 'validate_name', 'legacy_main',
                     'LEGACY_COMMANDS', 'CLAIM', 'RECEIPT', 'ID', 'KEY', 'SECRETS', 'state', 'count'):
            self.assertFalse(hasattr(vault, attr), attr)
        source = VAULT.read_text()
        self.assertNotIn('/api/claim', source)
        self.assertNotIn('.secret\'', source)
        # Only the 2–4 segment rule remains: single-segment legacy names are rejected.
        for bad in ('daily-note', 'note', 'a/b/c/d/e'):
            with self.assertRaises(vault.CliError):
                vault.check_name(bad)
        self.assertEqual(vault.check_name('demo/note'), 'demo/note')

    def test_r04_worker_legacy_endpoints_410(self):
        source = (PROJECT / 'worker' / 'index.ts').read_text()
        m = re.search(r'for \(const path of (\[[^\]]*\]\)) app\.all\(path, \(c\) => c\.json\(LEGACY_GONE, 410\)\)', source)
        self.assertIsNotNone(m)
        self.assertEqual(json.loads(m.group(1)[:-1]), ['/api/key', '/api/submit', '/api/claim', '/api/claim/*'])
        # No live handler for the old flow remains.
        for gone in ('FROM vault_state', 'INSERT INTO submissions', 'DELETE FROM submissions WHERE receipt',
                     'UPDATE authorizations'):
            self.assertNotIn(gone, source)
        # 410 routes must be registered before the /api/* 404 catch-all.
        self.assertLess(source.index('LEGACY_GONE, 410'), source.index('app.all("/api/*"'))

    def test_r05_root_page_has_no_legacy_form(self):
        main = (PROJECT / 'src' / 'main.tsx').read_text()
        for gone in ('/api/key', '/api/submit', 'AUTHORIZATION CODE', 'receipt', '<form', '<textarea'):
            self.assertNotIn(gone, main)
        self.assertIn('一次性链接', main)
        self.assertIn('RequestPage', main)


if __name__ == '__main__':
    unittest.main()
