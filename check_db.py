import sys; sys.path.insert(0, 'backend')
import asyncio, aiosqlite, json, time
from app.core.config import settings

async def check():
    async with aiosqlite.connect(settings.DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        cur = await db.execute('PRAGMA table_info(Students)')
        cols = [r[1] for r in await cur.fetchall()]
        print('Students cols:', cols)
        cur = await db.execute('PRAGMA table_info(Question_Vault)')
        cols = [r[1] for r in await cur.fetchall()]
        print('Question_Vault cols:', cols)
        cur = await db.execute('PRAGMA table_info(Student_Sessions)')
        cols = [r[1] for r in await cur.fetchall()]
        print('Student_Sessions cols:', cols)
        cur = await db.execute('PRAGMA table_info(Exams)')
        cols = [r[1] for r in await cur.fetchall()]
        print('Exams cols:', cols)
        cur = await db.execute('PRAGMA table_info(Submissions)')
        cols = [r[1] for r in await cur.fetchall()]
        print('Submissions cols:', cols)
        cur = await db.execute('PRAGMA table_info(Staff_Users)')
        cols = [r[1] for r in await cur.fetchall()]
        print('Staff_Users cols:', cols)
        now = int(time.time())
        print('Now (unix):', now)
        cur = await db.execute('SELECT id, start_time, login_open_time, duration_seconds, status FROM Exams')
        for r in await cur.fetchall():
            row = dict(r)
            print('Exam:', row)
            print('  start_time vs now:', row['start_time'] - now, 'seconds')
        # Sample questions
        cur = await db.execute('SELECT id, subject, topic, question_type, status, is_final_release FROM Question_Vault LIMIT 5')
        for r in await cur.fetchall():
            print('Q:', dict(r))
        # Sample sessions
        cur = await db.execute('SELECT * FROM Student_Sessions LIMIT 5')
        for r in await cur.fetchall():
            print('Session:', dict(r))

asyncio.run(check())
