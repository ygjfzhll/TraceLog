import io, shutil, sys
from pathlib import Path
ROOT = Path('/mnt/d/TraceLog')
ns = {'__name__': 'tracelog_tool', '__file__': str(ROOT / 'app.py')}
exec(compile(io.open(ROOT / 'app.py', encoding='utf-8').read(), 'app.py', 'exec'), ns)
encrypt = ns['encrypt_secret']
cfg_path = ROOT / 'config.yaml'
SENSITIVE = {'api_key', 'access_key_secret', 'access_key_id', 'token', 'password'}
before = {}
for prov in ('aliyun', 'nightingale', 'custom', 'mcp', 'mcp_vmlog', 'mcp_daily'):
    s = ns['_ai_setting'](prov)
    for k in SENSITIVE:
        if s.get(k):
            before[(prov, k)] = s[k]
shutil.copyfile(cfg_path, str(cfg_path) + '.bak')
lines = io.open(cfg_path, encoding='utf-8').read().splitlines()
section = ''
out = []
changed = 0
for raw in lines:
    stripped = raw.strip()
    indent = len(raw) - len(raw.lstrip(' '))
    if indent == 0 and stripped.endswith(':'):
        section = stripped[:-1]
        out.append(raw); continue
    if section == 'ai' and indent == 4 and ':' in stripped and not stripped.startswith('#'):
        key, _, val = stripped.partition(':')
        key = key.strip()
        if key in SENSITIVE:
            v = val.strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in ('"', "'"):
                v = v[1:-1]
            if v and not v.startswith('enc:v1:'):
                enc = encrypt(v)
                out.append('    %s: "%s"' % (key, enc))
                changed += 1
                continue
    out.append(raw)
io.open(cfg_path, 'w', encoding='utf-8', newline='').write('\n'.join(out) + '\n')
ok = True
for (prov, k), plain in before.items():
    now = ns['_ai_setting'](prov).get(k)
    if now != plain:
        ok = False
        print('MISMATCH', prov, k)
if not ok:
    shutil.copyfile(str(cfg_path) + '.bak', cfg_path)
    print('VERIFY FAILED - restored backup')
    sys.exit(1)
print('encrypted %d fields, round-trip verified, backup at config.yaml.bak' % changed)
