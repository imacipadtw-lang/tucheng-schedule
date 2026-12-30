"""Encrypt parent-response rows for the AI自駕車科學營 admin page (ai-car-camp/admin.html).

Usage: python3 ai-car-camp-encrypt.py rows.json PASSWORD ai-car-camp/results.enc.json
rows.json: [{"time":"2026/12/14 08:01:00","cls":"三年甲班","seat":"5","go":"參加"}, ...]  (oldest first)

Also writes results.public.json next to it: only class, seat and answer (latest per student, sorted by class and seat),
no names, no times, no reply order. The teacher approved publishing these three on 2026/12/29, so teachers can check who
has replied without a password (https://imacipadtw-lang.github.io/teachers/camp-list/). Commit both files together.
Rows with "add" in results.public.json were reported by the teacher (not in Gmail); seat may be a label without a number.
Both result pages merge them into the decrypted list, so they do not need to be in rows.json.

Prints "unchanged" and leaves the file alone when the existing file already holds the same rows,
so a scheduled run only commits when something new came in.
"""
import sys, json, os, base64, datetime
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

rows = json.load(open(sys.argv[1], encoding='utf8'))
pw = sys.argv[2].encode()
out = sys.argv[3]
b64e = lambda x: base64.b64encode(x).decode()
b64d = base64.b64decode

CLASSES = ['三年甲班', '四年甲班', '五年甲班', '六年甲班']

def write_public(updated):
    last = {}
    for r in rows:
        if r['cls'] in CLASSES and str(r['seat']).isdigit() and r['go'] in ('參加', '不參加'):
            last[(CLASSES.index(r['cls']), int(r['seat']))] = r['go']
    pub = [{'cls': CLASSES[c], 'seat': str(n), 'go': go} for (c, n), go in sorted(last.items())]
    path = os.path.join(os.path.dirname(out), 'results.public.json')
    old = []
    try:
        old = json.load(open(path, encoding='utf8')).get('rows') or []
    except Exception:
        pass
    # rows the teacher reported herself ("add" = when): keep them until the same seat answers online
    done = {(r['cls'], r['seat']) for r in pub}
    pub += [r for r in old if r.get('add') and r.get('cls') in CLASSES and (r['cls'], r['seat']) not in done]
    pub.sort(key=lambda r: (CLASSES.index(r['cls']), not r['seat'].isdigit(), int(r['seat']) if r['seat'].isdigit() else 0))
    if old == pub:
        print('public unchanged'); return
    json.dump({'updated': updated, 'rows': pub}, open(path, 'w', encoding='utf8'), ensure_ascii=False)
    print('public written', len(pub))

def kdf(salt, it):
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=it).derive(pw)

if os.path.exists(out):
    try:
        d = json.load(open(out))
        old = json.loads(AESGCM(kdf(b64d(d['salt']), d['iter'])).decrypt(b64d(d['iv']), b64d(d['ct']), None))
        if old.get('rows') == rows:
            write_public(old.get('updated', ''))
            print('unchanged', len(rows)); sys.exit(0)
    except Exception as e:
        print('could not read old file, rewriting:', type(e).__name__)

ITER = 310000
salt, iv = os.urandom(16), os.urandom(12)
tw = datetime.timezone(datetime.timedelta(hours=8))
data = {"updated": datetime.datetime.now(tw).strftime('%Y/%m/%d %H:%M'), "rows": rows}
ct = AESGCM(kdf(salt, ITER)).encrypt(iv, json.dumps(data, ensure_ascii=False).encode(), None)
json.dump({"v": 1, "iter": ITER, "salt": b64e(salt), "iv": b64e(iv), "ct": b64e(ct)}, open(out, 'w'))
write_public(data['updated'])
print('written', len(rows))
