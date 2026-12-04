import sys, sqlite3, json
sys.path.insert(0, 'backend')
from app.core.config import settings
from app.db.database import decrypt_field, encrypt_field

db = sqlite3.connect(settings.DB_PATH)
db.row_factory = sqlite3.Row

# Check questions with empty options
bad_ids = [1, 2, 4, 5, 8, 12, 13]
for qid in bad_ids:
    row = db.execute('SELECT id, question_type, question_text_encrypted, options_json_encrypted FROM Question_Vault WHERE id=?', (qid,)).fetchone()
    if row:
        raw_opts = row['options_json_encrypted']
        decrypted_text = decrypt_field(row['question_text_encrypted'] or '')
        decrypted_opts = decrypt_field(raw_opts or '')
        print(f"Q#{row['id']} type={row['question_type']}")
        print(f"  text (decrypted first 60): {decrypted_text[:60]}")
        print(f"  raw options field (first 40): {str(raw_opts or '')[:40]}")
        print(f"  decrypted options: {decrypted_opts}")
        print()
db.close()
