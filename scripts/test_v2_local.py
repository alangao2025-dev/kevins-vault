"""V2 stage-1 acceptance tests L1-L35 (docs/保险箱工具方案-V2.md §10.2).

Everything runs under a temporary VAULT_HOME; the real data directory is never
touched. Fixture values are only the ordinary daily sentences listed in §10.1.
Run: python3 scripts/test_v2_local.py -v
"""
import base64
import contextlib
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from urllib import parse

HERE = Path(__file__).resolve().parent
VAULT = HERE / 'vault.py'
sys.path.insert(0, str(HERE))
import vault  # noqa: E402

NOTE = '今天下午三点开会'
CARD = '周六上午去图书馆还书'
PIN = '记得买牛奶'
SHORT = '晚安'
POEM1 = '床前明月光'
POEM2 = '疑是地上霜，举头望明月'
POEM = POEM1 + '\n' + POEM2
VALUES = [NOTE, CARD, PIN, SHORT, POEM, POEM1, POEM2]
HOMES = []


def encodings(value):
    raw = value.encode('utf-8')
    return [raw, base64.b64encode(raw), base64.urlsafe_b64encode(raw),
            parse.quote(value, safe='').encode(), raw.hex().encode()]


@contextlib.contextmanager
def vault_root(home):
    old = vault.ROOT
    vault.ROOT = Path(home)
    try:
        yield
    finally:
        vault.ROOT = old


def new_home(seed=True):
    home = tempfile.mkdtemp(prefix='vault-v2-test-')
    HOMES.append(home)
    if seed:
        with vault_root(home):
            vault.write_item('demo/note', {'value': NOTE}, 'add', purpose='提醒开会')
            vault.write_item('demo/library', {'fields': {'card': CARD, 'pin': PIN}}, 'add', purpose='借书')
            vault.write_item('demo/short', {'value': SHORT}, 'add')
            vault.write_item('demo/poem', {'value': POEM}, 'add')
    return home


def cli_env(home, extra=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith('CLOUDFLARE_')}
    env['VAULT_HOME'] = home
    env.update(extra or {})
    return env


def cli(home, *args, extra_env=None, timeout=60):
    proc = subprocess.run([sys.executable, str(VAULT), *args], env=cli_env(home, extra_env),
                          stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
    proc.out = proc.stdout.decode('utf-8', 'replace')
    proc.err = proc.stderr.decode('utf-8', 'replace')
    return proc


def jcli(home, *args, **kw):
    proc = cli(home, *args, **kw)
    lines = proc.out.strip().splitlines()
    proc.json = json.loads(lines[-1]) if lines else None
    return proc


def py(code):
    return ['python3', '-c', code]


def run_dirs():
    return {p for p in os.listdir('/dev/shm') if p.startswith('kevins-vault-run-')}


def pid_dead(pid):
    try:
        with open(f'/proc/{pid}/stat') as f:
            return f.read().split(') ', 1)[1].split()[0] in ('Z', 'X')
    except FileNotFoundError:
        return True


class V2Local(unittest.TestCase):
    def setUp(self):
        self.home = new_home()
        self.scratch = tempfile.mkdtemp(prefix='vault-v2-scratch-')

    def tearDown(self):
        shutil.rmtree(self.scratch, ignore_errors=True)

    def assertNoValues(self, text):
        data = text.encode('utf-8') if isinstance(text, str) else text
        for value in VALUES:
            for enc in encodings(value):
                self.assertNotIn(enc, data)

    # --- run: injection and redaction ---------------------------------------
    def test_L01_env_single_redacted(self):
        p = cli(self.home, 'run', '--env', 'NOTE=demo/note', '--', *py('import os;print(os.environ["NOTE"])'))
        self.assertEqual(p.returncode, 0)
        self.assertEqual(p.out, '[REDACTED:demo/note]\n')
        self.assertIn('redactions=1', p.err)
        j = jcli(self.home, 'run', '--json', '--env', 'NOTE=demo/note', '--', *py('import os;print(os.environ["NOTE"])')).json
        self.assertEqual((j['ok'], j['exit_code'], j['stdout'], j['redactions']), (True, 0, '[REDACTED:demo/note]\n', 1))

    def test_L02_multi_field_refs(self):
        j = jcli(self.home, 'run', '--json', '--env', 'C=demo/library:card', '--env', 'P=demo/library:pin', '--',
                 *py('import os;print(os.environ["C"]);print(os.environ["P"])')).json
        self.assertEqual(j['stdout'], '[REDACTED:demo/library:card]\n[REDACTED:demo/library:pin]\n')
        self.assertEqual(j['refs'], ['demo/library:card', 'demo/library:pin'])

    def test_L03_sibling_field_redacted(self):
        j = jcli(self.home, 'run', '--json', '--env', 'C=demo/library:card', '--', *py('print("' + PIN + '")')).json
        self.assertEqual(j['stdout'], '[REDACTED:demo/library:pin]\n')

    def test_L04_field_required(self):
        marker = os.path.join(self.scratch, 'ran')
        p = jcli(self.home, 'run', '--env', 'X=demo/library', '--', *py(f'open({marker!r},"w")'))
        self.assertEqual((p.returncode, p.json['error']), (3, 'FIELD_REQUIRED'))
        self.assertFalse(os.path.exists(marker))

    def test_L05_field_not_found_and_not_found(self):
        marker = os.path.join(self.scratch, 'ran')
        for ref, code in (('demo/library:token', 'FIELD_NOT_FOUND'), ('demo/note:card', 'FIELD_NOT_FOUND'),
                          ('demo/none', 'NOT_FOUND')):
            p = jcli(self.home, 'run', '--env', 'X=' + ref, '--', *py(f'open({marker!r},"w")'))
            self.assertEqual((p.returncode, p.json['error']), (3, code), ref)
            self.assertFalse(os.path.exists(marker))

    def test_L06_encoded_variants(self):
        code = ('import os,base64,urllib.parse as u\n'
                'for k in ("N","C"):\n'
                ' v=os.environ[k];b=v.encode()\n'
                ' print(base64.b64encode(b).decode());print(base64.urlsafe_b64encode(b).decode())\n'
                ' print(u.quote(v,safe=""));print(b.hex())')
        j = jcli(self.home, 'run', '--json', '--env', 'N=demo/note', '--env', 'C=demo/library:card', '--', *py(code)).json
        self.assertEqual(j['stdout'].splitlines(),
                         ['[REDACTED:demo/note]'] * 4 + ['[REDACTED:demo/library:card]'] * 4)
        self.assertEqual(j['redactions'], 8)
        self.assertNoValues(j['stdout'])

    def test_L07_split_across_reads(self):
        code = ('import os,sys,time\n'
                'o=sys.stdout.buffer;o.write(b"x"*65530);o.flush()\n'
                'for c in os.environ["N"].encode():\n'
                ' o.write(bytes([c]));o.flush();time.sleep(0.005)\n'
                'o.write(b"\\n");o.flush()')
        p = cli(self.home, 'run', '--env', 'N=demo/note', '--', *py(code))
        self.assertEqual(p.out, 'x' * 65530 + '[REDACTED:demo/note]\n')
        self.assertIn('redactions=1', p.err)
        j = jcli(self.home, 'run', '--json', '--max-output', '200000', '--env', 'N=demo/note', '--', *py(code)).json
        self.assertTrue(j['stdout'].endswith('[REDACTED:demo/note]\n'))
        self.assertNoValues(j['stdout'])

    def test_L08_multiline(self):
        j = jcli(self.home, 'run', '--json', '--env', 'P=demo/poem', '--',
                 *py('import os;v=os.environ["P"];print(v);print("--");print(v.splitlines()[1])')).json
        self.assertEqual(j['stdout'], '[REDACTED:demo/poem]\n--\n[REDACTED:demo/poem]\n')

    def test_L09_short_value_warning(self):
        j = jcli(self.home, 'run', '--json', '--env', 'S=demo/short', '--', *py('import os;print(os.environ["S"])')).json
        self.assertEqual(j['stdout'], '[REDACTED:demo/short]\n')
        self.assertIn({'code': 'SHORT_VALUE', 'ref': 'demo/short'}, j['warnings'])

    # --- run: files, processes, environment ----------------------------------
    FILE_CHECK = ('import os,sys,json,hashlib,stat\n'
                  'f=os.environ["F"];d=os.path.dirname(f)\n'
                  'print(json.dumps({"dir":d,"fmode":oct(stat.S_IMODE(os.stat(f).st_mode)),'
                  '"dmode":oct(stat.S_IMODE(os.stat(d).st_mode)),'
                  '"same":hashlib.sha256(open(f,"rb").read()).hexdigest()==sys.argv[1]}))')

    def test_L10_file_injection(self):
        digest = hashlib.sha256(PIN.encode()).hexdigest()
        j = jcli(self.home, 'run', '--json', '--file', 'F=demo/library:pin', '--',
                 'python3', '-c', self.FILE_CHECK, digest).json
        info = json.loads(j['stdout'])
        self.assertTrue(info['dir'].startswith('/dev/shm/kevins-vault-run-'))
        self.assertEqual((info['fmode'], info['dmode'], info['same']), ('0o600', '0o700', True))
        self.assertFalse(os.path.exists(info['dir']))

    def test_L11_temp_cleanup_all_endings(self):
        show = 'import os,sys,time;print(os.path.dirname(os.environ["F"]),flush=True);'
        for extra, code, want in ((['--timeout', '30'], 'sys.exit(0)', 0), (['--timeout', '30'], 'sys.exit(5)', 5),
                                  (['--timeout', '2'], 'time.sleep(30)', 124)):
            j = jcli(self.home, 'run', '--json', *extra, '--file', 'F=demo/note', '--', *py(show + code)).json
            self.assertEqual(j['exit_code'], want)
            self.assertFalse(os.path.exists(j['stdout'].strip()), code)
        marker = os.path.join(self.scratch, 'info')
        code = (f'import os,time;open({marker!r}+".t","w").write(os.path.dirname(os.environ["F"])+" "+str(os.getpid()));'
                f'os.rename({marker!r}+".t",{marker!r});time.sleep(30)')
        proc = subprocess.Popen([sys.executable, str(VAULT), 'run', '--file', 'F=demo/note', '--', *py(code)],
                                env=cli_env(self.home), stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        for _ in range(100):
            if os.path.exists(marker):
                break
            time.sleep(0.1)
        with open(marker) as f:
            directory, child = f.read().split()
        self.assertTrue(os.path.isdir(directory))
        proc.send_signal(signal.SIGTERM)
        proc.communicate(timeout=20)
        self.assertEqual(proc.returncode, 128 + signal.SIGTERM)
        self.assertFalse(os.path.exists(directory))
        time.sleep(0.2)
        self.assertTrue(pid_dead(int(child)))

    def test_L12_timeout_kills_group(self):
        p = jcli(self.home, 'run', '--json', '--timeout', '2', '--', 'sh', '-c', 'sleep 30 & echo $$ $!; sleep 30')
        j = p.json
        self.assertEqual((j['exit_code'], j['error']), (124, 'TIMEOUT'))
        self.assertEqual(p.returncode, 124)
        time.sleep(0.3)
        for pid in j['stdout'].split():
            self.assertTrue(pid_dead(int(pid)), pid)

    def test_L13_no_values_in_cmdlines(self):
        code = ('import os,glob,time\n'
                'vals=[os.environ[k].encode() for k in ("N","C","P")]\n'
                'hit=False\n'
                'for f in glob.glob("/proc/[0-9]*/cmdline"):\n'
                ' try: d=open(f,"rb").read()\n'
                ' except OSError: continue\n'
                ' hit=hit or any(v in d for v in vals)\n'
                'print("FOUND" if hit else "CLEAN",flush=True);time.sleep(1.5)')
        proc = subprocess.Popen([sys.executable, str(VAULT), 'run', '--json', '--env', 'N=demo/note', '--env',
                                 'C=demo/library:card', '--file', 'P=demo/library:pin', '--', *py(code)],
                                env=cli_env(self.home), stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        time.sleep(0.6)
        seen = False
        for f in Path('/proc').glob('[0-9]*/cmdline'):
            try:
                data = f.read_bytes()
            except OSError:
                continue
            seen = seen or any(v.encode() in data for v in VALUES)
        out, _ = proc.communicate(timeout=30)
        self.assertFalse(seen)
        self.assertEqual(json.loads(out)['stdout'], 'CLEAN\n')

    def test_L14_cloudflare_env_stripped(self):
        p = cli(self.home, 'run', '--', *py('import os;print(os.environ.get("CLOUDFLARE_API_TOKEN","ABSENT"),'
                                            'os.environ.get("CLOUDFLARE_ACCOUNT_ID","ABSENT"))'),
                extra_env={'CLOUDFLARE_API_TOKEN': '测试假值', 'CLOUDFLARE_ACCOUNT_ID': '0' * 32})
        self.assertEqual(p.out, 'ABSENT ABSENT\n')

    def test_L15_no_shell(self):
        p = cli(self.home, 'run', '--', 'echo', 'a;b', '$HOME')
        self.assertEqual(p.out, 'a;b $HOME\n')

    def test_L16_exit_code_passthrough(self):
        self.assertEqual(cli(self.home, 'run', '--', *py('import sys;sys.exit(3)')).returncode, 3)
        self.assertEqual(jcli(self.home, 'run', '--json', '--', *py('import sys;sys.exit(3)')).json['exit_code'], 3)

    def test_L17_max_output(self):
        p = jcli(self.home, 'run', '--json', '--max-output', '100', '--', *py('print("x"*999)'))
        self.assertTrue(p.json['truncated'])
        self.assertLessEqual(len(p.json['stdout'].encode()), 100)
        self.assertEqual(len(p.out.strip().splitlines()), 1)

    # --- management ------------------------------------------------------------
    def test_L18_list(self):
        p = jcli(self.home, 'list')
        items = {i['name']: i for i in p.json['items']}
        self.assertEqual(set(items), {'demo/note', 'demo/library', 'demo/short', 'demo/poem'})
        self.assertEqual((items['demo/library']['type'], items['demo/library']['fields']), ('fields', ['card', 'pin']))
        self.assertEqual((items['demo/note']['type'], items['demo/note']['fields']), ('single', None))
        self.assertNoValues(p.stdout + p.stderr)
        self.assertEqual([i['name'] for i in jcli(self.home, 'list', '--prefix', 'demo/n').json['items']], ['demo/note'])

    def test_L19_delete_requires_reason(self):
        p = jcli(self.home, 'delete', 'demo/note')
        self.assertEqual((p.returncode, p.json['error']), (2, 'REASON_REQUIRED'))
        self.assertTrue((Path(self.home) / 'secrets/demo/note.json').exists())

    def test_L20_delete(self):
        p = jcli(self.home, 'delete', 'demo/note', '--reason', '用户：删掉开会提醒')
        self.assertEqual(p.returncode, 0)
        self.assertEqual(p.json, {'ok': True, 'deleted': 'demo/note', 'type': 'single', 'fields': None})
        self.assertFalse((Path(self.home) / 'secrets/demo/note.json').exists())
        self.assertFalse((Path(self.home) / 'secrets/.meta/demo/note.json').exists())
        records = jcli(self.home, 'audit', '--name', 'demo/note').json['records']
        self.assertEqual(records[-1]['event'], 'delete')
        self.assertEqual(records[-1]['reason'], '用户：删掉开会提醒')
        p = jcli(self.home, 'delete', 'demo/note', '--reason', '用户：删掉开会提醒')
        self.assertEqual((p.returncode, p.json['error']), (3, 'NOT_FOUND'))

    def allow(self):
        p = jcli(self.home, 'allow', 'demo/library', '--cmd', 'python3', '--reason', '用户：图书馆只给 python3 用')
        self.assertEqual(p.returncode, 0, p.out)
        return p

    def sh_pin(self, ref='demo/library:pin', marker=None):
        script = 'echo "$X"' + (f' > {marker}' if marker else '')
        return jcli(self.home, 'run', '--json', '--env', 'X=' + ref, '--', 'sh', '-c', script)

    def test_L21_allowlist_default_off(self):
        j = jcli(self.home, 'allowlist', 'status').json
        self.assertEqual((j['allowlist'], j['names']), ('off', []))

    def test_L22_allow_while_switch_off(self):
        j = self.allow().json
        self.assertEqual((j['allow_cmds'], j['allowlist']), (['python3'], 'off'))
        self.assertEqual(jcli(self.home, 'allowlist', 'status').json['names'],
                         [{'name': 'demo/library', 'allow_cmds': ['python3']}])
        p = self.sh_pin()
        self.assertEqual((p.returncode, p.json['stdout']), (0, '[REDACTED:demo/library:pin]\n'))

    def test_L23_allowlist_on(self):
        self.allow()
        self.assertEqual(jcli(self.home, 'allowlist', 'on', '--reason', '用户：打开命令清单').json['allowlist'], 'on')
        marker = os.path.join(self.scratch, 'ran')
        p = self.sh_pin(marker=marker)
        self.assertEqual((p.returncode, p.json['error']), (6, 'CMD_NOT_ALLOWED'))
        self.assertFalse(os.path.exists(marker))
        p = jcli(self.home, 'run', '--json', '--env', 'X=demo/library:pin', '--', *py('import os;print(os.environ["X"])'))
        self.assertEqual((p.returncode, p.json['stdout']), (0, '[REDACTED:demo/library:pin]\n'))
        p = self.sh_pin('demo/note')
        self.assertEqual((p.returncode, p.json['stdout']), (0, '[REDACTED:demo/note]\n'))

    def test_L24_allowlist_off(self):
        self.allow()
        jcli(self.home, 'allowlist', 'on', '--reason', '用户：打开命令清单')
        self.assertEqual(self.sh_pin().returncode, 6)
        self.assertEqual(jcli(self.home, 'allowlist', 'off', '--reason', '用户：关掉命令清单').json['allowlist'], 'off')
        p = self.sh_pin()
        self.assertEqual((p.returncode, p.json['stdout']), (0, '[REDACTED:demo/library:pin]\n'))

    def test_L25_audit_clean_and_complete(self):
        marker_arg = 'unique-argument-marker'
        cli(self.home, 'run', '--env', 'N=demo/note', '--', *py('import os,sys;print(os.environ["N"],sys.argv)'), marker_arg)
        jcli(self.home, 'run', '--env', 'X=demo/library', '--', 'true')
        cli(self.home, 'run', '--file', 'F=demo/poem', '--', 'cat', marker_arg)
        self.allow()
        jcli(self.home, 'allowlist', 'on', '--reason', '用户：打开命令清单')
        self.sh_pin()
        jcli(self.home, 'allowlist', 'off', '--reason', '用户：关掉命令清单')
        jcli(self.home, 'delete', 'demo/note', '--reason', '用户：把“' + NOTE + '”那个删掉')
        jcli(self.home, 'delete', 'demo/short')  # rejected: no reason
        raw = (Path(self.home) / 'audit.jsonl').read_bytes()
        records = [json.loads(line) for line in raw.decode().splitlines()]
        events = [r['event'] for r in records]
        self.assertEqual(events, ['run', 'run', 'run', 'allow', 'allowlist', 'run', 'allowlist', 'delete'])
        self.assertEqual(records[-1]['reason'], '用户：把“[REDACTED:demo/note]”那个删掉')
        self.assertEqual(records[1]['error'], 'FIELD_REQUIRED')
        self.assertEqual(records[5]['error'], 'CMD_NOT_ALLOWED')
        self.assertNotIn(marker_arg.encode(), raw)
        self.assertNotIn(b'sys.argv', raw)
        self.assertNoValues(raw)
        self.assertEqual(len(jcli(self.home, 'audit', '--limit', '3').json['records']), 3)
        # Every home used by the tests so far must also be clean.
        for home in HOMES:
            for path in Path(home).glob('audit*.jsonl'):
                self.assertNoValues(path.read_bytes())

    # --- storage layer -----------------------------------------------------------
    def test_L26_add_no_clobber(self):
        path = Path(self.home) / 'secrets/demo/note.json'
        before = path.read_bytes()
        with vault_root(self.home), self.assertRaises(vault.CliError) as ctx:
            vault.write_item('demo/note', {'value': CARD}, 'add')
        self.assertEqual(ctx.exception.code, 'ALREADY_EXISTS')
        self.assertEqual(path.read_bytes(), before)

    def test_L27_replace_whole_item(self):
        self.allow()
        with vault_root(self.home):
            result = vault.write_item('demo/library', {'fields': {'card': CARD, 'phone': NOTE}}, 'replace')
        self.assertEqual((result['action'], result['old_fields'], result['warning']),
                         ('replace', ['card', 'pin'], 'FIELDS_CHANGED'))
        data = json.loads((Path(self.home) / 'secrets/demo/library.json').read_text())
        self.assertEqual(data, {'version': 1, 'type': 'fields', 'fields': {'card': CARD, 'phone': NOTE}})
        meta = json.loads((Path(self.home) / 'secrets/.meta/demo/library.json').read_text())
        self.assertEqual((meta['fields'], meta['allow_cmds']), (['card', 'phone'], ['python3']))
        p = jcli(self.home, 'run', '--json', '--env', 'X=demo/library:pin', '--', 'true')
        self.assertEqual(p.json['error'], 'FIELD_NOT_FOUND')

    def test_L28_replace_failure_keeps_original(self):
        path = Path(self.home) / 'secrets/demo/library.json'
        before = path.read_bytes()
        real_replace = os.replace

        def failing(src, dst, *a, **kw):
            if str(dst) == str(path):
                raise OSError('simulated failure after temp file was written')
            return real_replace(src, dst, *a, **kw)
        os.replace = failing
        try:
            with vault_root(self.home), self.assertRaises(vault.CliError) as ctx:
                vault.write_item('demo/library', {'fields': {'card': NOTE, 'phone': SHORT}}, 'replace')
        finally:
            os.replace = real_replace
        self.assertEqual(ctx.exception.code, 'WRITE')
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual([p for p in os.listdir(path.parent) if p.startswith('.vault-')], [])
        meta = json.loads((Path(self.home) / 'secrets/.meta/demo/library.json').read_text())
        self.assertEqual(meta['fields'], ['card', 'pin'])

    def test_L29_concurrent_add(self):
        code = ('import sys,time,pathlib;sys.path.insert(0,sys.argv[1]);import vault\n'
                'vault.ROOT=pathlib.Path(sys.argv[2])\n'
                'while time.time()<float(sys.argv[4]): pass\n'
                'try:\n vault.write_item(sys.argv[3],{"value":sys.argv[5]},"add");print("OK")\n'
                'except vault.CliError as e: print(e.code)')
        for round_ in range(5):
            name = f'demo/race{round_}'
            start = str(time.time() + 0.5)
            procs = [subprocess.Popen([sys.executable, '-c', code, str(HERE), self.home, name, start, v],
                                      stdout=subprocess.PIPE, text=True) for v in (NOTE, CARD)]
            outs = sorted(p.communicate(timeout=30)[0].strip() for p in procs)
            self.assertEqual(outs, ['ALREADY_EXISTS', 'OK'])
            with vault_root(self.home):
                self.assertIn(vault.read_item(name)['value'], (NOTE, CARD))

    def test_L30_name_and_field_rules(self):
        with vault_root(self.home):
            for name in ('note', 'a/b/c/d/e', 'Demo/x'):
                with self.assertRaises(vault.CliError) as ctx:
                    vault.write_item(name, {'value': NOTE}, 'add')
                self.assertEqual(ctx.exception.code, 'BAD_NAME', name)
            for fields in ({'Card': CARD, 'pin': PIN}, [('card', CARD), ('card', PIN)], {'card': CARD}):
                with self.assertRaises(vault.CliError) as ctx:
                    vault.write_item('demo/new', {'fields': fields}, 'add')
                self.assertEqual(ctx.exception.code, 'BAD_FIELD', fields)
            self.assertFalse((Path(self.home) / 'secrets/demo/new.json').exists())
        for ref, code in (('note', 'BAD_NAME'), ('a/b/c/d/e', 'BAD_NAME'), ('Demo/x', 'BAD_NAME'),
                          ('demo/library:Card', 'BAD_FIELD')):
            p = jcli(self.home, 'run', '--env', 'X=' + ref, '--', 'true')
            self.assertEqual((p.returncode, p.json['error']), (2, code), ref)

    def test_L31_permissions(self):
        self.allow()
        jcli(self.home, 'allowlist', 'on', '--reason', '用户：打开命令清单')
        jcli(self.home, 'run', '--file', 'F=demo/note', '--', 'true')
        root = Path(self.home)
        for name in ('secrets/demo/note.json', 'secrets/.meta/demo/note.json', 'audit.jsonl', 'config.json'):
            self.assertTrue((root / name).exists(), name)
        for directory, dirs, files in os.walk(root):
            self.assertEqual(stat.S_IMODE(os.stat(directory).st_mode), 0o700, directory)
            for file in files:
                self.assertEqual(stat.S_IMODE(os.stat(os.path.join(directory, file)).st_mode), 0o600, file)

    def test_L32_gc(self):
        def make(tag, age):
            path = tempfile.mkdtemp(prefix=f'kevins-vault-run-test{tag}-', dir='/dev/shm')
            open(os.path.join(path, 'F'), 'w').close()
            os.utime(path, (time.time() - age, time.time() - age))
            return path
        old, new = make('old', 2 * 3600), make('new', 1800)
        try:
            self.assertEqual(jcli(self.home, 'list').returncode, 0)
            self.assertFalse(os.path.exists(old))
            self.assertTrue(os.path.exists(new))
            old = make('old', 2 * 3600)
            j = jcli(self.home, 'gc').json
            self.assertTrue(j['ok'])
            self.assertGreaterEqual(j['removed'], 1)
            self.assertFalse(os.path.exists(old))
            self.assertTrue(os.path.exists(new))
        finally:
            shutil.rmtree(old, ignore_errors=True)
            shutil.rmtree(new, ignore_errors=True)

    def test_L33_no_plaintext_commands(self):
        for args in (('get', 'demo/note'), ('show', 'demo/note'), ('export',), ('set', 'demo/note'),
                     ('show',), ('get',)):
            p = jcli(self.home, *args)
            self.assertEqual((p.returncode, p.json['ok'], p.json['error']), (2, False, 'BAD_ARGS'), args)
            self.assertNoValues(p.stdout + p.stderr)

    def test_L34_corrupt(self):
        path = Path(self.home) / 'secrets/demo/note.json'
        path.write_bytes(path.read_bytes()[:-3])
        marker = os.path.join(self.scratch, 'ran')
        p = jcli(self.home, 'run', '--env', 'N=demo/note', '--', *py(f'open({marker!r},"w")'))
        self.assertEqual((p.returncode, p.json['error']), (8, 'CORRUPT'))
        self.assertFalse(os.path.exists(marker))
        self.assertNoValues(p.stdout + p.stderr)
        self.assertNotIn(b'version', p.stdout + p.stderr)
        self.assertEqual(jcli(self.home, 'audit').json['records'][-1]['error'], 'CORRUPT')

    def test_L35_stage3_retirement_tests(self):
        # Stage 3 removed the legacy flow and its test_stage1.py; its replacement must pass.
        p = subprocess.run([sys.executable, str(HERE / 'test_stage3_retire.py')], cwd=HERE, capture_output=True, text=True,
                           timeout=120)
        self.assertEqual(p.returncode, 0, p.stderr[-2000:])
        self.assertIn('OK', p.stderr)


def tearDownModule():
    try:
        for home in HOMES:
            for path in Path(home).glob('audit*.jsonl'):
                data = path.read_bytes()
                for value in VALUES:
                    for enc in encodings(value):
                        if enc in data:
                            raise AssertionError('L25: audit contains a test value')
    finally:
        for home in HOMES:
            shutil.rmtree(home, ignore_errors=True)


if __name__ == '__main__':
    unittest.main()
