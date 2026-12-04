import sys, os, base64
sys.path.insert(0, 'backend')
from app.core.config import settings
from app.db.database import _TDE_KEY

print('TDE Key file path:', settings.TDE_KEY_FILE if hasattr(settings, 'TDE_KEY_FILE') else 'N/A')
print('TDE Key length:', len(_TDE_KEY) if _TDE_KEY else 0)
print('TDE Key (b64):', base64.b64encode(_TDE_KEY or b'').decode()[:40] + '...')

# Check how many questions decrypt successfully
import sqlite3, json
db = sqlite3.connect(settings.DB_PATH)
db.row_factory = sqlite3.Row

from app.db.database import decrypt_field

rows = db.execute('SELECT id, question_text_encrypted, options_json_encrypted FROM Question_Vault ORDER BY id').fetchall()
decrypt_ok = 0
decrypt_fail = 0
fail_ids = []
for r in rows:
    text = decrypt_field(r['question_text_encrypted'] or '')
    if text:
        decrypt_ok += 1
    else:
        decrypt_fail += 1
        fail_ids.append(r['id'])

print(f'\nDecrypt OK: {decrypt_ok}')
print(f'Decrypt FAIL (wrong key): {decrypt_fail}')
print(f'Failed IDs: {fail_ids}')
db.close()
