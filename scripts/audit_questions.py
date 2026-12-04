import sys, sqlite3
sys.path.insert(0, 'backend')
from app.core.config import settings
from app.db.database import decrypt_field

db = sqlite3.connect(settings.DB_PATH)
db.row_factory = sqlite3.Row

# 1. Check ALL question options - especially IDs 14-29
print("=== QUESTION OPTIONS AUDIT ===")
rows = db.execute("SELECT id, question_type, options_json_encrypted, status FROM Question_Vault ORDER BY id").fetchall()
for r in rows:
    opts_raw = decrypt_field(r['options_json_encrypted'] or '')
    import json
    try:
        opts = json.loads(opts_raw) if opts_raw else []
    except:
        opts = []
    qt = r['question_type'] or ''
    needs_opts = qt.lower() in ['mcq', 'single_choice', 'multiple_choice', 'true_false']
    flag = " <-- PROBLEM" if (needs_opts and len(opts) < 2) else ""
    print(f"  Q#{r['id']:2d} [{r['status'][:3]}] {qt:20s} opts={len(opts)}{flag}")

# 2. Check Aarav's current status
print("\n=== STUDENT STATUS ===")
students = db.execute("SELECT uuid, name, status FROM Students ORDER BY id").fetchall()
for s in students:
    print(f"  {s['name']}: {s['status']}")

db.close()
