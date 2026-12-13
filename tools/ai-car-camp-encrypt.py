"""Encrypt parent-response rows for the AI自駕車科學營 admin page (ai-car-camp/admin.html).

Usage: python3 ai-car-camp-encrypt.py rows.json PASSWORD ai-car-camp/results.enc.json
rows.json: [{"time":"2026/12/14 08:01:00","cls":"三年甲班","seat":"5","go":"參加"}, ...]  (oldest first)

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

def kdf(salt, it):
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=it).derive(pw)

if os.path.exists(out):
    try:
        d = json.load(open(out))
        old = json.loads(AESGCM(kdf(b64d(d['salt']), d['iter'])).decrypt(b64d(d['iv']), b64d(d['ct']), None))
        if old.get('rows') == rows:
            print('unchanged', len(rows)); sys.exit(0)
    except Exception as e:
        print('could not read old file, rewriting:', type(e).__name__)

ITER = 310000
salt, iv = os.urandom(16), os.urandom(12)
tw = datetime.timezone(datetime.timedelta(hours=8))
data = {"updated": datetime.datetime.now(tw).strftime('%Y/%m/%d %H:%M'), "rows": rows}
ct = AESGCM(kdf(salt, ITER)).encrypt(iv, json.dumps(data, ensure_ascii=False).encode(), None)
json.dump({"v": 1, "iter": ITER, "salt": b64e(salt), "iv": b64e(iv), "ct": b64e(ct)}, open(out, 'w'))
print('written', len(rows))
