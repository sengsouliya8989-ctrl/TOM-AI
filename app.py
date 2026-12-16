import os, time, csv, io, re, secrets, json, urllib.request, urllib.error
from contextlib import contextmanager
from flask import Flask, request, jsonify, session, Response, render_template_string
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or "local-dev-only-change-me"
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true",
    PERMANENT_SESSION_LIFETIME=60 * 60 * 24 * 14,
)
DATABASE_URL = os.environ.get("DATABASE_URL", "")
IS_PG = DATABASE_URL.startswith(("postgres://", "postgresql://"))
LOGIN_TRIES = {}

@contextmanager
def db():
    if IS_PG:
        import psycopg
        from psycopg.rows import dict_row
        c = psycopg.connect(DATABASE_URL, row_factory=dict_row, connect_timeout=8)
    else:
        import sqlite3
        c = sqlite3.connect(os.environ.get("SQLITE_PATH", "tom_ai.sqlite3"), timeout=10)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys=ON")
    try:
        yield c
        c.commit()
    except Exception:
        c.rollback()
        raise
    finally:
        c.close()

def execute(c, sql, params=()):
    if IS_PG:
        sql = sql.replace("?", "%s")
        return c.execute(sql, params)
    return c.execute(sql, params)

def init_db():
    with db() as c:
        if IS_PG:
            execute(c, "CREATE TABLE IF NOT EXISTS app_meta (id INTEGER PRIMARY KEY, created_at TIMESTAMPTZ DEFAULT NOW())")
            execute(c, "INSERT INTO app_meta (id) VALUES (1) ON CONFLICT (id) DO NOTHING")
            execute(c, """CREATE TABLE IF NOT EXISTS users (
                id BIGSERIAL PRIMARY KEY, username VARCHAR(40) UNIQUE NOT NULL,
                password_hash TEXT NOT NULL, created_at TIMESTAMPTZ DEFAULT NOW())""")
            execute(c, """CREATE TABLE IF NOT EXISTS tasks (
                id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                title VARCHAR(240) NOT NULL, detail TEXT DEFAULT '', status VARCHAR(20) DEFAULT 'todo',
                priority VARCHAR(20) DEFAULT 'normal', created_at TIMESTAMPTZ DEFAULT NOW(),
                updated_at TIMESTAMPTZ DEFAULT NOW())""")
        else:
            execute(c, "CREATE TABLE IF NOT EXISTS app_meta (id INTEGER PRIMARY KEY, created_at TEXT DEFAULT CURRENT_TIMESTAMP)")
            execute(c, "INSERT OR IGNORE INTO app_meta (id) VALUES (1)")
            execute(c, """CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
            execute(c, """CREATE TABLE IF NOT EXISTS tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                title TEXT NOT NULL, detail TEXT DEFAULT '', status TEXT DEFAULT 'todo',
                priority TEXT DEFAULT 'normal', created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT DEFAULT CURRENT_TIMESTAMP)""")

def user_count(c):
    return execute(c, "SELECT COUNT(*) AS n FROM users").fetchone()["n"]

def current_user():
    return session.get("uid")

def require_auth():
    if not current_user():
        return jsonify(error="ກະລຸນາເຂົ້າລະບົບ"), 401
    return None

def csrf_ok():
    return secrets.compare_digest(str(session.get("csrf", "")), str(request.headers.get("X-CSRF-Token", "")))

@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'self'; frame-ancestors 'none'"
    return resp

@app.get("/healthz")
def health():
    try:
        with db() as c:
            execute(c, "SELECT 1")
        return jsonify(status="ok", database="connected")
    except Exception:
        return jsonify(status="degraded", database="unavailable"), 503

@app.get("/api/setup-status")
def setup_status():
    with db() as c:
        return jsonify(needs_setup=(user_count(c) == 0))

@app.post("/api/setup")
def setup():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip().lower()
    password = str(data.get("password", ""))
    if not re.fullmatch(r"[a-z0-9_]{3,40}", username):
        return jsonify(error="ຊື່ຜູ້ໃຊ້ຕ້ອງມີ 3-40 ຕົວອັກສອນ a-z, 0-9 ຫຼື _"), 400
    if len(password) < 12:
        return jsonify(error="ລະຫັດຜ່ານຕ້ອງມີຢ່າງໜ້ອຍ 12 ຕົວ"), 400
    try:
        with db() as c:
            if IS_PG:
                execute(c, "SELECT id FROM app_meta WHERE id=1 FOR UPDATE")
            else:
                c.execute("BEGIN IMMEDIATE")
            if user_count(c) != 0:
                return jsonify(error="ການຕັ້ງຄ່າຄັ້ງທຳອິດສຳເລັດແລ້ວ"), 409
            cur = execute(c, "INSERT INTO users (username,password_hash) VALUES (?,?) RETURNING id",
                          (username, generate_password_hash(password)))
            row = cur.fetchone()
            uid = row["id"]
        session.clear()
        session["uid"] = uid
        session["username"] = username
        session["csrf"] = secrets.token_urlsafe(24)
        session.permanent = True
        return jsonify(ok=True, username=username, csrf=session["csrf"])
    except Exception:
        return jsonify(error="ສ້າງບັນຊີບໍ່ສຳເລັດ ຫຼືຊື່ຜູ້ໃຊ້ຊ້ຳ"), 400

@app.post("/api/login")
def login():
    ip = request.headers.get("X-Forwarded-For", request.remote_addr or "unknown").split(",")[0][:80]
    now = time.time()
    times = [t for t in LOGIN_TRIES.get(ip, []) if now - t < 600]
    if len(times) >= 8:
        return jsonify(error="ລອງຫຼາຍເກີນໄປ ກະລຸນາລໍຖ້າ 10 ນາທີ"), 429
    data = request.get_json(silent=True) or {}
    username, password = str(data.get("username", "")).strip().lower(), str(data.get("password", ""))
    with db() as c:
        row = execute(c, "SELECT id,username,password_hash FROM users WHERE username=?", (username,)).fetchone()
    if not row or not check_password_hash(row["password_hash"], password):
        times.append(now); LOGIN_TRIES[ip] = times
        return jsonify(error="ຊື່ຜູ້ໃຊ້ ຫຼືລະຫັດຜ່ານບໍ່ຖືກ"), 401
    LOGIN_TRIES.pop(ip, None)
    session.clear(); session["uid"] = row["id"]; session["username"] = row["username"]
    session["csrf"] = secrets.token_urlsafe(24); session.permanent = True
    return jsonify(ok=True, username=row["username"], csrf=session["csrf"])

@app.post("/api/logout")
def logout():
    if not csrf_ok(): return jsonify(error="Invalid CSRF token"), 403
    session.clear()
    return jsonify(ok=True)

@app.get("/api/me")
def me():
    if not current_user(): return jsonify(authenticated=False)
    return jsonify(authenticated=True, username=session.get("username"), csrf=session.get("csrf"))

@app.get("/api/tasks")
def tasks():
    e = require_auth()
    if e: return e
    with db() as c:
        rows = execute(c, "SELECT id,title,detail,status,priority,created_at,updated_at FROM tasks WHERE user_id=? ORDER BY id DESC", (current_user(),)).fetchall()
    return jsonify(tasks=[dict(r) for r in rows])

@app.post("/api/tasks")
def add_task():
    e = require_auth()
    if e: return e
    if not csrf_ok(): return jsonify(error="Invalid CSRF token"), 403
    d = request.get_json(silent=True) or {}
    title = str(d.get("title", "")).strip()
    if not title or len(title) > 240: return jsonify(error="ຫົວຂໍ້ວຽກ 1-240 ຕົວອັກສອນ"), 400
    status = d.get("status", "todo")
    priority = d.get("priority", "normal")
    if status not in ("todo","doing","done"): status="todo"
    if priority not in ("low","normal","high"): priority="normal"
    with db() as c:
        row = execute(c, "INSERT INTO tasks(user_id,title,detail,status,priority) VALUES (?,?,?,?,?) RETURNING id,title,detail,status,priority,created_at,updated_at",
                      (current_user(), title, str(d.get("detail",""))[:4000], status, priority)).fetchone()
    return jsonify(task=dict(row)), 201

@app.patch("/api/tasks/<int:task_id>")
def update_task(task_id):
    e = require_auth()
    if e: return e
    if not csrf_ok(): return jsonify(error="Invalid CSRF token"), 403
    d = request.get_json(silent=True) or {}
    allowed = {"title":240,"detail":4000,"status":20,"priority":20}
    fields, values = [], []
    for k, limit in allowed.items():
        if k in d:
            v = str(d[k])[:limit]
            if k == "title" and not v.strip(): return jsonify(error="ຫົວຂໍ້ຫ້າມວ່າງ"), 400
            if k == "status" and v not in ("todo","doing","done"): continue
            if k == "priority" and v not in ("low","normal","high"): continue
            fields.append(k+"=?"); values.append(v)
    if not fields: return jsonify(error="ບໍ່ມີຂໍ້ມູນປ່ຽນ"), 400
    fields.append("updated_at=CURRENT_TIMESTAMP")
    values.extend([task_id,current_user()])
    with db() as c:
        row = execute(c, "UPDATE tasks SET "+",".join(fields)+" WHERE id=? AND user_id=? RETURNING id,title,detail,status,priority,created_at,updated_at", values).fetchone()
    if not row: return jsonify(error="ບໍ່ພົບວຽກ"), 404
    return jsonify(task=dict(row))

@app.delete("/api/tasks/<int:task_id>")
def delete_task(task_id):
    e = require_auth()
    if e: return e
    if not csrf_ok(): return jsonify(error="Invalid CSRF token"), 403
    with db() as c:
        cur = execute(c, "DELETE FROM tasks WHERE id=? AND user_id=?", (task_id,current_user()))
        n = cur.rowcount
    return jsonify(ok=bool(n))

@app.post("/api/command")
def command():
    e = require_auth()
    if e: return e
    if not csrf_ok(): return jsonify(error="Invalid CSRF token"), 403
    msg = str((request.get_json(silent=True) or {}).get("text","")).strip()
    low = msg.lower()
    if low in ("ຊ່ວຍ","help"):
        return jsonify(reply="ຄຳສັ່ງ: ຊ່ວຍ | ລາຍງານ | ລາຍການວຽກ | ເພີ່ມວຽກ: ຊື່ວຽກ")
    if low in ("ລາຍງານ","ສະຖານະ"):
        with db() as c:
            rows = execute(c,"SELECT status,COUNT(*) AS n FROM tasks WHERE user_id=? GROUP BY status",(current_user(),)).fetchall()
        counts={r["status"]:r["n"] for r in rows}
        return jsonify(reply=f"ທັງໝົດ {sum(counts.values())} ວຽກ | ລໍຖ້າ {counts.get('todo',0)} | ກຳລັງເຮັດ {counts.get('doing',0)} | ສຳເລັດ {counts.get('done',0)}")
    if low in ("ລາຍການວຽກ","ວຽກທັງໝົດ"):
        with db() as c:
            rows=execute(c,"SELECT title,status FROM tasks WHERE user_id=? ORDER BY id DESC LIMIT 20",(current_user(),)).fetchall()
        return jsonify(reply="\n".join([f"• {r['title']} — {r['status']}" for r in rows]) or "ຍັງບໍ່ມີວຽກ")
    if msg.startswith("ເພີ່ມວຽກ:"):
        title=msg.split(":",1)[1].strip()
        if not title: return jsonify(reply="ກະລຸນາໃສ່ຊື່ວຽກ")
        with db() as c:
            execute(c,"INSERT INTO tasks(user_id,title) VALUES (?,?)",(current_user(),title[:240]))
        return jsonify(reply="ເພີ່ມວຽກແລ້ວ: "+title)
    return jsonify(reply="ຂ້ອຍຍັງບໍ່ເຂົ້າໃຈຄຳສັ່ງນີ້. ພິມ 'ຊ່ວຍ' ເພື່ອເບິ່ງຄຳສັ່ງ.")


@app.get("/api/ai/status")
def ai_status():
    e = require_auth()
    if e: return e
    return jsonify(configured=bool(os.environ.get("GEMINI_API_KEY")),
                   provider="Google Gemini" if os.environ.get("GEMINI_API_KEY") else None,
                   model=os.environ.get("GEMINI_MODEL", "gemini-3.8-flash"))

@app.post("/api/ai/chat")
def ai_chat():
    e = require_auth()
    if e: return e
    if not csrf_ok(): return jsonify(error="Invalid CSRF token"), 403
    key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not key:
        return jsonify(error="AI Core ຍັງບໍ່ໄດ້ເຊື່ອມ. ຕ້ອງຕັ້ງ GEMINI_API_KEY ໃນ Render Environment ກ່ອນ."), 503
    data = request.get_json(silent=True) or {}
    message = str(data.get("message", "")).strip()
    if not message or len(message) > 4000:
        return jsonify(error="ຂໍ້ຄວາມຕ້ອງມີ 1-4000 ຕົວອັກສອນ"), 400
    agents = {
        "jarvis": "You are TOM AI, the Lao-first personal assistant and central coordinator.",
        "marketing": "You are TOM AI Marketing Manager. Focus on marketing strategy, audience, positioning, campaign planning and measurable KPIs.",
        "creative": "You are TOM AI Creative Director. Focus on creative concepts, art direction, brand consistency and production briefs.",
        "designer": "You are TOM AI Graphic Designer. Focus on layout, typography, visual hierarchy, production specifications and practical design guidance.",
        "content": "You are TOM AI Content Creator. Focus on Lao and English copywriting, social content, scripts and content calendars.",
        "event": "You are TOM AI Event Planner. Focus on event concepts, operations, schedules, suppliers, budgets and risk plans.",
        "analyst": "You are TOM AI Data Analyst. Focus on KPIs, reporting, campaign analysis, assumptions and clear calculations."
    }
    agent = str(data.get("agent", "jarvis"))
    if agent not in agents: agent = "jarvis"
    history = data.get("history", [])
    if not isinstance(history, list): history = []
    transcript = []
    for item in history[-8:]:
        if isinstance(item, dict) and item.get("role") in ("user", "assistant"):
            content = str(item.get("content", ""))[:1800]
            if content: transcript.append(("TOM" if item["role"] == "user" else "TOM AI") + ": " + content)
    transcript.append("TOM: " + message)
    prompt = "\n".join(transcript)
    system_instruction = (
        agents[agent] + " Respond naturally in Lao unless the user requests another language. "
        "Be practical, structured and honest. Do not claim to have performed actions you did not perform. "
        "You may plan, analyze and draft. Never publish, send, purchase, book, spend money, change access, "
        "delete data or connect personal accounts without explicit approval. Do not ask for passwords, OTPs or API keys. "
        "Do not claim access to Gmail, Drive, Calendar, contacts, photos, location or private files. "
        "When information is missing, state assumptions. The user is a marketing and creative professional in Laos; "
        "automotive brands and creative/event planning may be relevant when the request says so."
    )
    body = json.dumps({
        "model": os.environ.get("GEMINI_MODEL", "gemini-3.8-flash"),
        "system_instruction": system_instruction,
        "input": prompt,
        "store": False,
        "generation_config": {"thinking_level": "low"}
    }).encode("utf-8")
    req = urllib.request.Request(
        "https://generativelanguage.googleapis.com/v1beta/interactions",
        data=body, headers={"Content-Type": "application/json", "x-goog-api-key": key}, method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=45) as response:
            result = json.loads(response.read().decode("utf-8"))
        outputs = []
        for step in result.get("steps", []):
            if step.get("type") == "model_output":
                for part in step.get("content", []):
                    if part.get("type") == "text" and part.get("text"):
                        outputs.append(part["text"])
        answer = "\n".join(outputs).strip()
        if not answer:
            return jsonify(error="AI ບໍ່ສົ່ງຄຳຕອບກັບມາ. ລອງໃໝ່."), 502
        return jsonify(reply=answer, model=result.get("model", os.environ.get("GEMINI_MODEL", "gemini-3.8-flash")))
    except urllib.error.HTTPError as ex:
        detail = ex.read().decode("utf-8", "ignore")[:500]
        if ex.code == 429: msg = "AI Free Tier ເຖິງຂີດຈຳກັດຊົ່ວຄາວ. ກວດໂຄຕ້າໃນ Google AI Studio."
        elif ex.code in (401, 403): msg = "API Key ຫຼືສິດໃຊ້ Gemini ບໍ່ຖືກຕ້ອງ. ກວດກາ API Key ແລະ Free Tier."
        else: msg = "Gemini API ຕອບກັບຜິດພາດ. HTTP " + str(ex.code)
        app.logger.warning("Gemini API error %s: %s", ex.code, detail)
        return jsonify(error=msg), 502
    except Exception as ex:
        app.logger.warning("Gemini API connection error: %s", str(ex)[:300])
        return jsonify(error="ບໍ່ສາມາດເຊື່ອມ Gemini API ໄດ້. ກວດສະຖານະ Server ແລະ Network."), 502

@app.get("/api/export.csv")
def export_csv():
    e=require_auth()
    if e: return e
    with db() as c:
        rows=execute(c,"SELECT id,title,detail,status,priority,created_at,updated_at FROM tasks WHERE user_id=? ORDER BY id",(current_user(),)).fetchall()
    out=io.StringIO(); w=csv.writer(out); w.writerow(["id","title","detail","status","priority","created_at","updated_at"])
    for r in rows: w.writerow([r[k] for k in ("id","title","detail","status","priority","created_at","updated_at")])
    return Response("\ufeff"+out.getvalue(),mimetype="text/csv",headers={"Content-Disposition":"attachment; filename=tom-ai-tasks.csv"})

HTML = r"""<!doctype html>
<html lang="lo"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#050b16"><link rel="manifest" href="/manifest.webmanifest"><title>TOM AI — Command Center</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Sans+Thai:wght@300;400;500;600;700&family=Orbitron:wght@400;500;600;700;800&display=swap');
:root{color-scheme:dark;--bg:#050b16;--panel:rgba(11,24,42,.82);--line:rgba(91,179,226,.2);--cyan:#65dfff;--blue:#4b91ff;--mint:#69f2c1;--muted:#8197ad;--white:#e9f6ff;font-family:'IBM Plex Sans Thai',system-ui,sans-serif;background:var(--bg);color:var(--white)}
*{box-sizing:border-box}body{margin:0;min-height:100vh;background:radial-gradient(ellipse at 52% -15%,rgba(27,111,170,.22),transparent 42%),radial-gradient(ellipse at 100% 55%,rgba(17,71,120,.12),transparent 38%),#050b16;overflow-x:hidden}
body:before{content:"";position:fixed;inset:0;pointer-events:none;opacity:.18;background-image:linear-gradient(rgba(86,169,214,.08) 1px,transparent 1px),linear-gradient(90deg,rgba(86,169,214,.08) 1px,transparent 1px);background-size:42px 42px;mask-image:linear-gradient(to bottom,black,transparent 85%)}
header{height:76px;padding:0 clamp(16px,4vw,56px);display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid var(--line);background:rgba(4,12,24,.78);backdrop-filter:blur(18px);position:sticky;top:0;z-index:5}
.brand{font:700 19px Orbitron,sans-serif;letter-spacing:3px;color:#e9f8ff}.brand em{font-style:normal;color:var(--cyan)}.brandline{font:10px Orbitron,sans-serif;letter-spacing:2px;color:#6e91a9;margin-top:5px}
.topright{display:flex;align-items:center;gap:14px}.live{font:10px Orbitron,sans-serif;letter-spacing:1.4px;color:var(--mint);display:flex;align-items:center;gap:8px}.dot{width:7px;height:7px;border-radius:50%;background:var(--mint);box-shadow:0 0 12px var(--mint)}
main{max-width:1440px;margin:0 auto;padding:28px clamp(14px,3vw,42px) 54px}.eyebrow{font:10px Orbitron,sans-serif;letter-spacing:2.5px;color:var(--cyan);text-transform:uppercase}.hero{display:grid;grid-template-columns:minmax(0,1fr) 300px;gap:28px;align-items:center;padding:22px 0 26px}.hero h1{font-size:clamp(26px,4vw,42px);line-height:1.25;margin:9px 0 8px;font-weight:600;letter-spacing:.2px}.hero p{color:var(--muted);margin:0;max-width:700px;font-size:14px}.hero-aside{border-left:1px solid var(--line);padding:12px 0 12px 22px}.hero-aside strong{font:600 13px Orbitron,sans-serif;color:var(--cyan);letter-spacing:1.3px}.hero-aside div{color:var(--muted);font-size:12px;margin-top:7px}
.grid{display:grid;grid-template-columns:1.1fr .9fr;gap:18px}.panel{background:linear-gradient(145deg,rgba(15,35,58,.92),rgba(7,17,31,.9));border:1px solid var(--line);border-radius:17px;padding:20px;box-shadow:0 12px 40px rgba(0,0,0,.18);position:relative;overflow:hidden}.panel:after{content:"";position:absolute;top:0;left:20px;width:70px;height:1px;background:var(--cyan);box-shadow:0 0 12px var(--cyan);opacity:.7}
.panelhead{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:16px}.panel h2{font-size:16px;margin:0;font-weight:600}.panelhint{font:9px Orbitron,sans-serif;color:#7397ae;letter-spacing:1.3px}
.corepanel{min-height:320px;display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;background:radial-gradient(circle at 50% 48%,rgba(24,111,162,.19),transparent 48%),linear-gradient(145deg,rgba(11,29,50,.96),rgba(5,14,27,.96))}
.core{width:176px;height:176px;border-radius:50%;position:relative;display:grid;place-items:center;margin:6px auto 17px;background:radial-gradient(circle,rgba(53,173,220,.13) 0 37%,transparent 38%);border:1px solid rgba(101,223,255,.35);box-shadow:0 0 32px rgba(54,179,232,.16),inset 0 0 28px rgba(54,179,232,.1);animation:glow 4s ease-in-out infinite}
.core:before,.core:after{content:"";position:absolute;inset:10px;border:1px dashed rgba(101,223,255,.45);border-radius:50%;animation:spin 22s linear infinite}.core:after{inset:-8px;border:1px solid rgba(75,145,255,.24);border-left-color:transparent;border-right-color:transparent;animation:spin 13s linear infinite reverse}
.coreinner{width:112px;height:112px;border-radius:50%;border:1px solid rgba(101,223,255,.55);display:flex;flex-direction:column;align-items:center;justify-content:center;background:radial-gradient(circle,rgba(40,150,206,.24),rgba(4,16,31,.9));box-shadow:inset 0 0 22px rgba(101,223,255,.16),0 0 22px rgba(101,223,255,.14)}
.coreinner b{font:700 25px Orbitron,sans-serif;letter-spacing:1px;color:#d9f8ff;text-shadow:0 0 14px #4ecfff}.coreinner span{font:8px Orbitron,sans-serif;letter-spacing:2px;color:var(--cyan);margin-top:5px}
.corelabel{font:11px Orbitron,sans-serif;letter-spacing:2px;color:var(--cyan)}.corecaption{font-size:12px;color:var(--muted);margin-top:5px}
@keyframes spin{to{transform:rotate(360deg)}}@keyframes glow{50%{box-shadow:0 0 46px rgba(54,179,232,.25),inset 0 0 38px rgba(54,179,232,.16)}}
.metrics{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-top:14px}.metric{padding:13px;border:1px solid rgba(91,179,226,.15);border-radius:12px;background:rgba(5,16,29,.56)}.metric b{display:block;font:600 21px Orbitron,sans-serif;color:#dff8ff}.metric span{font-size:11px;color:var(--muted)}
input,textarea,select,button{font:inherit;border-radius:10px;padding:12px 13px;border:1px solid rgba(107,164,202,.26);background:#071629;color:#effaff;outline:none}input:focus,textarea:focus,select:focus{border-color:var(--cyan);box-shadow:0 0 0 3px rgba(101,223,255,.08)}button{cursor:pointer;background:linear-gradient(100deg,#167da8,#2866bd);border:1px solid rgba(101,223,255,.4);color:white;font-weight:600;transition:.2s}button:hover{filter:brightness(1.18);transform:translateY(-1px)}button.secondary{background:rgba(28,57,82,.72);color:#cceeff;border-color:var(--line)}button.danger{background:#542d3a;color:#fff;border:0}input,textarea,select{width:100%;margin:6px 0}textarea{resize:vertical}
.row{display:flex;gap:9px;flex-wrap:wrap}.row>*{flex:1;min-width:0}.hidden{display:none!important}.error{color:#ff9caa}.success{color:var(--mint)}.muted{color:var(--muted)}.small{font-size:11px}
.task{border:1px solid rgba(91,179,226,.17);border-radius:12px;padding:13px;margin:9px 0;background:rgba(4,15,28,.5)}.tasktop{display:flex;justify-content:space-between;gap:10px;align-items:center}.tasktop strong{font-size:14px}.tag{font-size:11px;color:#9fc5dc}.task .row{margin-top:10px}.task button{font-size:11px;padding:8px}.tasklist{max-height:470px;overflow:auto;padding-right:3px}
.agentgrid{display:grid;grid-template-columns:repeat(3,1fr);gap:10px}.agent{border:1px solid rgba(91,179,226,.16);background:rgba(5,17,31,.65);border-radius:12px;padding:13px}.agentico{font:16px Orbitron,sans-serif;color:var(--cyan);margin-bottom:8px}.agent b{display:block;font-size:12px}.agent small{display:block;color:var(--muted);font-size:10px;margin-top:4px}.agentstate{display:inline-flex;align-items:center;gap:5px;font:8px Orbitron,sans-serif;letter-spacing:1px;color:#8fa9ba;margin-top:10px}.agentstate:before{content:"";width:5px;height:5px;border-radius:50%;background:#8297a8}
.commandbox{display:flex;gap:9px}.commandbox input{flex:1}.commandbox button{min-width:100px}#reply{white-space:pre-wrap;line-height:1.7;color:#bdeeff;margin:12px 0 0;font-size:13px;min-height:20px}
.authwrap{min-height:calc(100vh - 130px);display:grid;place-items:center}.authcard{width:min(100%,440px);text-align:center;padding:34px}.authcard .core{width:130px;height:130px}.authcard .coreinner{width:84px;height:84px}.authcard .coreinner b{font-size:19px}.authcard h1{font-size:22px;margin:20px 0 6px}.authcard p{font-size:13px;color:var(--muted)}.authcard button{width:100%;margin-top:10px}
footer{padding:28px 0 0;text-align:center;color:#557188;font:9px Orbitron,sans-serif;letter-spacing:1.4px}
#userbar button{padding:8px 12px;font-size:11px}
@media(max-width:850px){.hero{grid-template-columns:1fr}.hero-aside{border-left:0;border-top:1px solid var(--line);padding:12px 0 0}.grid{grid-template-columns:1fr}.agentgrid{grid-template-columns:repeat(2,1fr)}}
@media(max-width:520px){header{height:66px}.brand{font-size:16px}.brandline{font-size:8px}.live{font-size:8px}.hero{padding:18px 0}.panel{padding:15px}.agentgrid{grid-template-columns:1fr 1fr}.metrics{gap:6px}.metric{padding:10px}.metric b{font-size:17px}.tasktop{align-items:flex-start;flex-direction:column}.commandbox{flex-direction:column}.commandbox button{width:100%}}
</style></head><body>
<header><div><div class="brand">TOM <em>AI</em></div><div class="brandline">PERSONAL INTELLIGENCE SYSTEM</div></div><div class="topright"><div class="live"><i class="dot"></i> PRIVATE WORKSPACE</div><div id="userbar" class="hidden"><span id="who" class="small"></span> <button class="secondary" onclick="logout()">ອອກ</button></div></div></header>
<main>
<section id="auth" class="authwrap"><div class="panel authcard"><div class="core"><div class="coreinner"><b>J.A.R</b><span>TOM CORE</span></div></div><div class="eyebrow">SECURE ACCESS GATE</div><h1 id="authTitle">ກຳລັງກວດລະບົບ...</h1><p id="authHelp">ຕັ້ງຄ່າບັນຊີເຈົ້າຂອງ TOM AI</p><input id="username" placeholder="Username" autocomplete="username"><input id="password" type="password" placeholder="Password (ຢ່າງໜ້ອຍ 12 ຕົວ)" autocomplete="current-password"><button onclick="authSubmit()" id="authBtn">ສ້າງບັນຊີ</button><p id="authMsg" class="error"></p><div class="small muted">ENCRYPTED SESSION · OWNER ACCESS</div></div></section>
<section id="app" class="hidden">
<div class="hero"><div><div class="eyebrow">COMMAND CENTER / V 2.0</div><h1>ສະບາຍດີ, <span style="color:var(--cyan)">TOM.</span><br>ລະບົບພ້ອມຮັບຄຳສັ່ງ.</h1><p>ສູນກາງຄວບຄຸມວຽກ ແລະທີມ AI ສ່ວນຕົວ. ຟັງຊັນ AI Agents ແລະ Voice ຈະເປີດໃຊ້ຕາມແຜນພັດທະນາ.</p></div><div class="hero-aside"><strong>J.A.R.V.I.S INSPIRED INTERFACE</strong><div>CORE STATUS · TASK CONTROL · AGENT WORKSPACE</div></div></div>
<div class="grid">
<div>
<div class="panel corepanel"><div class="eyebrow">CENTRAL INTELLIGENCE</div><div class="core"><div class="coreinner"><b>J.A.R</b><span>CORE</span></div></div><div class="corelabel">TOM AI CORE</div><div class="corecaption">Local command engine · Connected to workspace</div></div>
<div class="metrics"><div class="metric"><b id="metricTotal">—</b><span>ວຽກທັງໝົດ</span></div><div class="metric"><b id="metricDoing">—</b><span>ກຳລັງເຮັດ</span></div><div class="metric"><b id="metricDone">—</b><span>ສຳເລັດແລ້ວ</span></div></div>
<div class="panel" style="margin-top:16px"><div class="panelhead"><div><div class="eyebrow">TASK INTAKE</div><h2>ມອບໝາຍວຽກໃໝ່</h2></div><span class="panelhint">INPUT / 01</span></div><input id="title" placeholder="ຊື່ວຽກ ຫຼືໂປຣເຈັກ"><textarea id="detail" placeholder="ລາຍລະອຽດ, ເປົ້າໝາຍ, ກຳນົດສົ່ງ..." rows="3"></textarea><div class="row"><select id="priority"><option value="normal">ຄວາມສຳຄັນປົກກະຕິ</option><option value="high">ດ່ວນ</option><option value="low">ຕ່ຳ</option></select><button onclick="addTask()">+ ບັນທຶກວຽກ</button></div></div>
</div>
<div>
<div class="panel"><div class="panelhead"><div><div class="eyebrow">AI PERSONNEL</div><h2>ທີມ AI ຂອງ TOM</h2></div><span class="panelhint">AGENT MATRIX</span></div><div class="agentgrid">
<div class="agent"><div class="agentico">01</div><b>Marketing Manager</b><small>Strategy & Planning</small><span class="agentstate">PLANNED</span></div>
<div class="agent"><div class="agentico">02</div><b>Creative Director</b><small>Creative Direction</small><span class="agentstate">PLANNED</span></div>
<div class="agent"><div class="agentico">03</div><b>Graphic Designer</b><small>Artwork & Visual</small><span class="agentstate">PLANNED</span></div>
<div class="agent"><div class="agentico">04</div><b>Content Creator</b><small>Copy & Social Content</small><span class="agentstate">PLANNED</span></div>
<div class="agent"><div class="agentico">05</div><b>Event Planner</b><small>Events & Operations</small><span class="agentstate">PLANNED</span></div>
<div class="agent"><div class="agentico">06</div><b>Data Analyst</b><small>KPI & Performance</small><span class="agentstate">PLANNED</span></div>
</div><p class="small muted" style="margin:14px 0 0">Agent roles are interface placeholders; autonomous execution is not connected yet.</p></div>
<div class="panel" style="margin-top:16px"><div class="panelhead"><div><div class="eyebrow">MISSION CONTROL</div><h2>ລາຍການວຽກ</h2></div><span id="counts" class="panelhint">SYNCING...</span></div><div class="row" style="margin-bottom:10px"><button class="secondary" onclick="loadTasks()">↻ Refresh</button><button class="secondary" onclick="location.href='/api/export.csv'">Export CSV</button></div><div id="tasks" class="tasklist"></div></div>
</div></div>
<div class="panel" style="margin-top:18px"><div class="panelhead"><div><div class="eyebrow">TOM AI INTERFACE</div><h2>JARVIS AI Conversation</h2></div><span class="panelhint" id="aiState">CHECKING AI CORE</span></div><div class="row"><select id="agentSelect"><option value="jarvis">JARVIS · Personal Assistant</option><option value="marketing">Marketing Manager</option><option value="creative">Creative Director</option><option value="designer">Graphic Designer</option><option value="content">Content Creator</option><option value="event">Event Planner</option><option value="analyst">Data Analyst</option></select></div><div id="chatLog" style="min-height:110px;max-height:360px;overflow:auto;padding:10px;border:1px solid rgba(91,179,226,.17);border-radius:12px;margin:10px 0;background:rgba(4,15,28,.45)"><p class="muted small">TOM AI · ພ້ອມຮັບຄຳຖາມ. ການສົນທະນານີ້ຈະຢູ່ໃນ Session ປັດຈຸບັນ.</p></div><div class="commandbox"><input id="aiInput" placeholder="TOM, ຊ່ວຍວາງແຜນ Marketing ໃຫ້ຂ້ອຍ..."><button class="secondary" onclick="startVoiceForAI()" id="aiVoiceBtn">🎙 Voice</button><button onclick="askAI()" id="aiSendBtn">Send</button></div><p class="small muted" id="aiPrivacy">AI Core ຕ້ອງຕັ້ງຄ່າ API Key ກ່ອນໃຊ້. ຂໍ້ຄວາມທີ່ສົ່ງຈະໄປຫາ Gemini API ເມື່ອເຊື່ອມຕໍ່ແລ້ວ.</p><hr style="border:0;border-top:1px solid var(--line);margin:16px 0"><div class="eyebrow">LOCAL COMMANDS</div><div class="commandbox"><input id="cmd" placeholder="ຄຳສັ່ງ: ຊ່ວຍ / ລາຍງານ / ເພີ່ມວຽກ: ..."><button class="secondary" onclick="startVoice()" id="voiceBtn">🎙 Voice</button><button onclick="command()">Run</button></div><p id="voiceStatus" class="small muted">LOCAL VOICE COMMAND · Browser support required</p><p id="reply"></p></div>
<footer>TOM AI · PRIVATE INTELLIGENCE WORKSPACE · BUILDING THE FUTURE</footer>
</section></main>
<script>
let csrf='',needsSetup=false;

let aiHistory=[];
async function checkAI(){try{let d=await api('/api/ai/status');aiState.textContent=d.configured?'AI CORE · CONNECTED':'AI CORE · NOT CONNECTED';aiState.style.color=d.configured?'var(--mint)':'#f2c879';if(!d.configured)aiPrivacy.textContent='AI ຍັງບໍ່ເຊື່ອມ. ຕ້ອງເພີ່ມ GEMINI_API_KEY ໃນ Render Environment ໂດຍເຈົ້າເອງ. ບໍ່ຕ້ອງສົ່ງ Key ໃຫ້ ChatGPT.';else aiPrivacy.textContent='Gemini AI ເຊື່ອມແລ້ວ. ຂໍ້ຄວາມແລະປະຫວັດສົນທະນາສັ້ນໆຈະຖືກສົ່ງໄປ Google ເພື່ອປະມວນຜົນ.'}catch(e){aiState.textContent='AI CORE · STATUS ERROR'}}
function addChat(role,text){let p=document.createElement('p');p.style.cssText='white-space:pre-wrap;line-height:1.7;font-size:13px;margin:9px 0;padding:10px 12px;border-radius:10px;background:'+(role==='user'?'rgba(35,105,151,.2)':'rgba(21,52,76,.35)');let b=document.createElement('b');b.textContent=role==='user'?'TOM':'TOM AI';b.style.color=role==='user'?'#7dcfff':'#75e8d0';let span=document.createElement('span');span.textContent='\n'+text;p.append(b,span);chatLog.append(p);chatLog.scrollTop=chatLog.scrollHeight}
async function askAI(){let msg=aiInput.value.trim();if(!msg)return;addChat('user',msg);aiInput.value='';aiSendBtn.disabled=true;aiSendBtn.textContent='Thinking...';try{let d=await api('/api/ai/chat',{method:'POST',body:JSON.stringify({message:msg,agent:agentSelect.value,history:aiHistory})});addChat('assistant',d.reply);aiHistory.push({role:'user',content:msg},{role:'assistant',content:d.reply});aiHistory=aiHistory.slice(-8)}catch(e){addChat('assistant',e.message)}finally{aiSendBtn.disabled=false;aiSendBtn.textContent='Send'}}
function startVoiceForAI(){const SR=window.SpeechRecognition||window.webkitSpeechRecognition;if(!SR){aiPrivacy.textContent='Browser ນີ້ບໍ່ຮອງຮັບ Speech Recognition. ລອງ Chrome.';return}let rec=new SR();rec.lang='lo-LA';rec.interimResults=false;aiVoiceBtn.disabled=true;aiPrivacy.textContent='ກຳລັງຟັງ...';rec.onresult=e=>{aiInput.value=e.results[0][0].transcript;askAI()};rec.onerror=e=>{aiPrivacy.textContent='Voice error: '+e.error};rec.onend=()=>{aiVoiceBtn.disabled=false};try{rec.start()}catch(e){aiVoiceBtn.disabled=false}}

async function api(url,opts={}){opts.headers={...(opts.headers||{}),'Content-Type':'application/json'};if(csrf)opts.headers['X-CSRF-Token']=csrf;let r=await fetch(url,opts);let d=await r.json().catch(()=>({}));if(!r.ok)throw Error(d.error||'Request failed');return d}
async function boot(){try{let me=await api('/api/me');if(me.authenticated){csrf=me.csrf;showApp(me.username);checkAI();return}let s=await api('/api/setup-status');needsSetup=s.needs_setup;document.getElementById('authTitle').textContent=needsSetup?'ຕັ້ງຄ່າ TOM AI':'ເຂົ້າລະບົບ';document.getElementById('authHelp').textContent=needsSetup?'ສ້າງບັນຊີເຈົ້າຂອງຄັ້ງທຳອິດ. ຈື່ລະຫັດຜ່ານໄວ້.':'ໃຊ້ບັນຊີ TOM AI ຂອງເຈົ້າ.';document.getElementById('authBtn').textContent=needsSetup?'ສ້າງບັນຊີ':'ເຂົ້າລະບົບ'}catch(e){document.getElementById('authMsg').textContent='ບໍ່ສາມາດເຊື່ອມ Server: '+e.message}}
async function authSubmit(){let u=username.value,p=password.value;try{let d=await api(needsSetup?'/api/setup':'/api/login',{method:'POST',body:JSON.stringify({username:u,password:p})});csrf=d.csrf;showApp(d.username)}catch(e){authMsg.textContent=e.message}}
function showApp(u){auth.classList.add('hidden');app.classList.remove('hidden');userbar.classList.remove('hidden');who.textContent=u;loadTasks()}
async function logout(){try{await api('/api/logout',{method:'POST'})}finally{location.reload()}}
async function loadTasks(){try{let d=await api('/api/tasks');counts.textContent=d.tasks.length+' ວຽກ';let total=d.tasks.length,doing=d.tasks.filter(t=>t.status==='doing').length,done=d.tasks.filter(t=>t.status==='done').length;document.getElementById('metricTotal').textContent=total;document.getElementById('metricDoing').textContent=doing;document.getElementById('metricDone').textContent=done;tasks.innerHTML='';for(let t of d.tasks){let el=document.createElement('div');el.className='task';let top=document.createElement('div');top.className='tasktop';let title=document.createElement('strong');title.textContent=t.title;let meta=document.createElement('span');meta.className='tag';meta.textContent=(t.priority==='high'?'ດ່ວນ':t.priority==='low'?'ຕ່ຳ':'ປົກກະຕິ')+' • '+(t.status==='done'?'ສຳເລັດ':t.status==='doing'?'ກຳລັງເຮັດ':'ລໍຖ້າ');top.append(title,meta);el.append(top);if(t.detail){let p=document.createElement('p');p.className='muted';p.textContent=t.detail;el.append(p)}let actions=document.createElement('div');actions.className='row';for(let [label,status] of [['ລໍຖ້າ','todo'],['ກຳລັງເຮັດ','doing'],['ສຳເລັດ','done']]){let b=document.createElement('button');b.className='secondary';b.textContent=label;b.onclick=()=>patchTask(t.id,{status});actions.append(b)}let del=document.createElement('button');del.className='danger';del.textContent='ລຶບ';del.onclick=()=>removeTask(t.id);actions.append(del);el.append(actions);tasks.append(el)}}catch(e){tasks.textContent=e.message}}
async function addTask(){try{await api('/api/tasks',{method:'POST',body:JSON.stringify({title:title.value,detail:detail.value,priority:priority.value})});title.value='';detail.value='';loadTasks()}catch(e){alert(e.message)}}
async function patchTask(id,d){try{await api('/api/tasks/'+id,{method:'PATCH',body:JSON.stringify(d)});loadTasks()}catch(e){alert(e.message)}}
async function removeTask(id){if(!confirm('ຢືນຢັນລຶບວຽກນີ້?'))return;try{await api('/api/tasks/'+id,{method:'DELETE'});loadTasks()}catch(e){alert(e.message)}}
async function command(){try{let d=await api('/api/command',{method:'POST',body:JSON.stringify({text:cmd.value})});reply.textContent=d.reply;loadTasks()}catch(e){reply.textContent=e.message}}
function speakReply(text){if(!('speechSynthesis' in window))return;window.speechSynthesis.cancel();let u=new SpeechSynthesisUtterance(text);u.lang='lo-LA';u.rate=0.92;let vs=window.speechSynthesis.getVoices();let v=vs.find(x=>x.lang&&x.lang.toLowerCase().startsWith('lo'))||vs.find(x=>x.lang&&x.lang.toLowerCase().startsWith('th'));if(v){u.voice=v;if(!v.lang.toLowerCase().startsWith('lo'))u.lang=v.lang}window.speechSynthesis.speak(u)}
function startVoice(){const SR=window.SpeechRecognition||window.webkitSpeechRecognition;if(!SR){voiceStatus.textContent='Browser ນີ້ບໍ່ຮອງຮັບ Speech Recognition. ລອງ Chrome ໃນ Android ຫຼື Desktop.';return}let rec=new SR();rec.lang='lo-LA';rec.interimResults=false;rec.maxAlternatives=1;voiceStatus.textContent='LISTENING · ກຳລັງຟັງ...';voiceBtn.disabled=true;rec.onresult=e=>{cmd.value=e.results[0][0].transcript;voiceStatus.textContent='VOICE CAPTURED · '+cmd.value;command().then(()=>speakReply(reply.textContent))};rec.onerror=e=>{voiceStatus.textContent='VOICE ERROR · '+e.error+' · ສາມາດພິມຄຳສັ່ງແທນໄດ້'};rec.onend=()=>{voiceBtn.disabled=false};try{rec.start()}catch(e){voiceBtn.disabled=false;voiceStatus.textContent='ບໍ່ສາມາດເປີດໄມໂຄຣໂຟນໄດ້'}}

if('serviceWorker' in navigator){window.addEventListener('load',()=>navigator.serviceWorker.register('/sw.js').catch(()=>{}));}
boot();
</script></body></html>"""

@app.get("/")
def index():
    return render_template_string(HTML)

@app.get("/manifest.webmanifest")
def manifest():
    return jsonify(name="TOM AI", short_name="TOM AI", start_url="/", display="standalone",
                   background_color="#0c1220", theme_color="#101827",
                   description="Lao-first TOM AI task workspace",
                   icons=[{"src":"/icon.svg","sizes":"any","type":"image/svg+xml","purpose":"any maskable"}])

@app.get("/icon.svg")
def icon():
    return Response('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"><rect width="512" height="512" rx="112" fill="#101827"/><path d="M90 145h332v58H300v180h-88V203H90z" fill="#e7eef9"/><circle cx="382" cy="355" r="32" fill="#79d5b0"/></svg>', mimetype="image/svg+xml")

@app.get("/sw.js")
def service_worker():
    js = """const CACHE='tom-ai-shell-v1';
const SHELL=['/','/manifest.webmanifest','/icon.svg'];
self.addEventListener('install',e=>e.waitUntil(caches.open(CACHE).then(c=>c.addAll(SHELL))));
self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(k=>k!==CACHE).map(k=>caches.delete(k))))));
self.addEventListener('fetch',e=>{
  const u=new URL(e.request.url);
  if(e.request.method!=='GET'||u.origin!==self.location.origin||u.pathname.startsWith('/api/'))return;
  if(e.request.mode==='navigate'){e.respondWith(fetch(e.request).then(r=>{const copy=r.clone();caches.open(CACHE).then(c=>c.put('/',copy));return r}).catch(()=>caches.match('/')));return;}
  e.respondWith(caches.match(e.request).then(hit=>hit||fetch(e.request)));
});"""
    return Response(js, mimetype="application/javascript", headers={"Service-Worker-Allowed":"/"})

@app.get("/robots.txt")
def robots():
    return Response("User-agent: *\nDisallow: /\n", mimetype="text/plain")

init_db()
