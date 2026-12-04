import json, urllib.request, urllib.error

def api(method, path, body=None, headers=None):
    url = 'http://127.0.0.1:8080' + path
    data = json.dumps(body).encode() if body else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header('Content-Type', 'application/json')
    if headers:
        for k, v in headers.items():
            req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, {}

s, auth = api('POST', '/api/v1/student/authenticate', {'identifier': 'UUID-1788088589-NV2026-001'})
tok = auth.get('token', '')
s, paper = api('GET', '/api/v1/student/exam', headers={'Authorization': 'Bearer ' + tok})
qs = paper.get('questions', [])
mcq_qs = [q for q in qs if (q.get('type') or q.get('question_type') or '').lower() in ['mcq', 'single_choice', 'multiple_choice']]
print('MCQ/choice questions:', len(mcq_qs))
bad_qs = [q for q in mcq_qs if len(q.get('options', [])) < 2]
print('Questions with < 2 options:', len(bad_qs))
for q in bad_qs:
    qt = q.get('type') or q.get('question_type')
    opts = q.get('options', [])
    print('  Q_id=' + str(q.get('id')) + ' type=' + str(qt) + ' options=' + str(opts))
    print('  All keys:', list(q.keys()))
