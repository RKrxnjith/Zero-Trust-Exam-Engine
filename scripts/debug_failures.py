import json, urllib.request, urllib.error

BASE = "http://127.0.0.1:8080"

def api(method, path, body=None, headers=None):
    url = BASE + path
    data = json.dumps(body).encode('utf-8') if body else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header('Content-Type', 'application/json')
    if headers:
        for k, v in headers.items():
            req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read())
        except Exception:
            return e.code, {}

# Admin token
s, d = api('POST', '/api/v1/admin/auth/login', {'email': 'admin@nivasha.org', 'password': 'admin@1234'})
token = d.get('token', '')
headers = {'X-Admin-Token': f'Bearer {token}'}

# 1. Check student list structure
s, students = api('GET', '/api/v1/admin/students', headers=headers)
print(f"\n1. STUDENTS endpoint status={s}")
if isinstance(students, list) and students:
    print('   Keys:', list(students[0].keys())[:15])
    print('   First uuid:', students[0].get('uuid', 'MISSING'))
    uuids = [s.get('uuid', '') for s in students]
    print('   All uuids:', uuids)
elif isinstance(students, dict):
    print('   Dict keys:', list(students.keys()))
    sub_list = students.get('students', students.get('data', []))
    if sub_list:
        print('   Sub-list first keys:', list(sub_list[0].keys())[:10] if sub_list else [])
else:
    print('   Response:', str(students)[:300])

# 2. Check MCQ question options
s, auth = api('POST', '/api/v1/student/authenticate', {'identifier': 'UUID-1788088589-NV2026-001'})
tok = auth.get('token', '')
print(f"\n2. STUDENT AUTH status={s}")
s, paper = api('GET', '/api/v1/student/exam', headers={'Authorization': f'Bearer {tok}'})
print(f"   PAPER fetch status={s}")
qs = paper.get('questions', [])
print(f"   Total questions: {len(qs)}")
for q in qs[:3]:
    qt = (q.get('type') or q.get('question_type') or '?').lower()
    opts = q.get('options', 'MISSING')
    print(f"   Q#{q.get('id')} type={qt} options={opts}")

# 3. Forensic
s, forensic = api('POST', '/api/v1/admin/forensic/trace', {'leak_text': 'determine the work done'}, headers=headers)
print(f"\n3. FORENSIC status={s}")
print('   Keys:', list(forensic.keys()) if isinstance(forensic, dict) else type(forensic).__name__)
print('   Full:', str(forensic)[:500])
