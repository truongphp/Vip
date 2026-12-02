#!/usr/bin/env python3
import email.parser
import email.policy
import subprocess
import urllib.request
from pathlib import Path

ACCOUNT_ID = "96a2167938ad8dfcd36a0a3f021fefe5"
SCRIPT_NAME = "locket-gold-vantruong"
TOKEN = "cfut_XauJicKlDeSXOgOPiAd0G59YJcos97XzEil5MM4c087019eb"

url = f"https://api.cloudflare.com/client/v4/accounts/{ACCOUNT_ID}/workers/scripts/{SCRIPT_NAME}/content/v2"
req = urllib.request.Request(url, headers={"Authorization": f"Bearer {TOKEN}"})

with urllib.request.urlopen(req, timeout=30) as r:
    ct = r.headers.get("Content-Type", "")
    raw = r.read()

code = None
if "multipart/" in ct.lower():
    msg = email.parser.BytesParser(policy=email.policy.default).parsebytes(
        f"Content-Type: {ct}\r\nMIME-Version: 1.0\r\n\r\n".encode() + raw
    )
    for part in msg.walk():
        if part.is_multipart():
            continue
        fname = part.get_filename() or part.get_param("name", header="content-disposition") or ""
        ptype = part.get_content_type()
        if fname.endswith((".js", ".mjs")) or "javascript" in ptype:
            code = part.get_payload(decode=True).decode("utf-8")
            break
else:
    code = raw.decode("utf-8")

if not code:
    raise SystemExit("Không tách được file JS từ phản hồi Cloudflare!")

Path("worker.js").write_text(code, encoding="utf-8")
print(f"✅ Đã lưu worker.js ({len(code.splitlines())} dòng)")

subprocess.run(["git", "add", "worker.js"], check=False)
if subprocess.run(["git", "status", "--porcelain"], text=True, capture_output=True).stdout.strip():
    subprocess.run(["git", "commit", "-m", "Add recovered worker.js"], check=False)
    res = subprocess.run(["git", "push"], text=True, capture_output=True)
    print("🚀 Đã push worker.js lên GitHub!" if res.returncode == 0 else f"⚠️ Lỗi git push: {res.stderr.strip()}")
