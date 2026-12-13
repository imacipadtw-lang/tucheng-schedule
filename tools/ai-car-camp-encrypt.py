"""Encrypt parent-response rows for the admin page.
Usage: python3 encrypt_results.py rows.json PASSWORD out.json
rows.json: [{"time":"2026/12/13 20:30:01","cls":"三年甲班","seat":"5","go":"參加"}, ...] (oldest first)
"""
import sys,json,os,base64,datetime
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
rows=json.load(open(sys.argv[1],encoding='utf8')); pw=sys.argv[2]; out=sys.argv[3]
ITER=310000
salt=os.urandom(16); iv=os.urandom(12)
key=PBKDF2HMAC(algorithm=hashes.SHA256(),length=32,salt=salt,iterations=ITER).derive(pw.encode())
tw=datetime.timezone(datetime.timedelta(hours=8))
data={"updated":datetime.datetime.now(tw).strftime('%Y/%m/%d %H:%M'),"rows":rows}
ct=AESGCM(key).encrypt(iv,json.dumps(data,ensure_ascii=False).encode(),None)
b=lambda x:base64.b64encode(x).decode()
json.dump({"v":1,"iter":ITER,"salt":b(salt),"iv":b(iv),"ct":b(ct)},open(out,'w'))
print('ok',len(rows))
