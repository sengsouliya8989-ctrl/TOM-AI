import os, time, csv, io, re, secrets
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

@app.get("/api/export.csv")
def export_csv():
    e=require_auth()
    if e: return e
    with db() as c:
        rows=execute(c,"SELECT id,title,detail,status,priority,created_at,updated_at FROM tasks WHERE user_id=? ORDER BY id",(current_user(),)).fetchall()
    out=io.StringIO(); w=csv.writer(out); w.writerow(["id","title","detail","status","priority","created_at","updated_at"])
    for r in rows: w.writerow([r[k] for k in ("id","title","detail","status","priority","created_at","updated_at")])
    return Response("\ufeff"+out.getvalue(),mimetype="text/csv",headers={"Content-Disposition":"attachment; filename=tom-ai-tasks.csv"})

HTML = r"""<!doctype html><html lang="lo"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#101827"><link rel="manifest" href="/manifest.webmanifest"><title>TOM AI</title><style>
:root{color-scheme:dark;font-family:system-ui,sans-serif;background:#0c1220;color:#edf2fa}*{box-sizing:border-box}body{margin:0}header{padding:22px max(18px,calc((100% - 1000px)/2));background:#111b2d;border-bottom:1px solid #27354b;display:flex;justify-content:space-between;align-items:center}main{max-width:1000px;margin:24px auto;padding:0 16px}.brand{font-size:23px;font-weight:800;letter-spacing:1px}.muted{color:#9baac0}.panel{background:#141f32;border:1px solid #293951;border-radius:16px;padding:18px;margin:14px 0}.row{display:flex;gap:10px;flex-wrap:wrap}.row>*{flex:1}input,textarea,select,button{font:inherit;border-radius:10px;padding:12px;border:1px solid #3a4a62;background:#0d1728;color:#fff}button{cursor:pointer;background:#d9e5f7;color:#111b2d;font-weight:700;border:0}button.secondary{background:#293951;color:#eaf1fb}button.danger{background:#542d3a;color:#fff}input,textarea,select{width:100%;margin:6px 0}h1{font-size:25px}h2{font-size:18px}.task{border:1px solid #30415b;border-radius:12px;padding:13px;margin:9px 0}.tasktop{display:flex;justify-content:space-between;gap:10px}.tag{font-size:12px;color:#b9c9df}.hidden{display:none}.error{color:#ff9caa}.success{color:#91e0ba}#reply{white-space:pre-wrap;line-height:1.6}.small{font-size:12px}@media(max-width:600px){header{padding:16px}.tasktop{display:block}}
</style></head><body><header><div><div class="brand">TOM AI</div><div class="muted small">Lao-first • Private workspace</div></div><div id="userbar" class="hidden"><span id="who"></span> <button class="secondary" onclick="logout()">ອອກ</button></div></header>
<main><section id="auth" class="panel"><h1 id="authTitle">ກຳລັງກວດລະບົບ...</h1><p class="muted" id="authHelp">ຕັ້ງຄ່າບັນຊີເຈົ້າຂອງ TOM AI</p><input id="username" placeholder="Username" autocomplete="username"><input id="password" type="password" placeholder="Password (ຢ່າງໜ້ອຍ 12 ຕົວ)" autocomplete="current-password"><button onclick="authSubmit()" id="authBtn">ສ້າງບັນຊີ</button><p id="authMsg" class="error"></p></section>
<section id="app" class="hidden"><h1>ສູນຄວບຄຸມວຽກ</h1><p class="muted">ຈັດການວຽກ, ຕິດຕາມສະຖານະ ແລະສະຫຼຸບຜົນ.</p>
<div class="panel"><h2>ເພີ່ມວຽກໃໝ່</h2><input id="title" placeholder="ຊື່ວຽກ"><textarea id="detail" placeholder="ລາຍລະອຽດ (ຖ້າມີ)" rows="2"></textarea><div class="row"><select id="priority"><option value="normal">ປົກກະຕິ</option><option value="high">ດ່ວນ</option><option value="low">ຕ່ຳ</option></select><button onclick="addTask()">+ ເພີ່ມວຽກ</button></div></div>
<div class="panel"><div class="row"><div><h2>ລາຍການວຽກ</h2><span id="counts" class="muted small"></span></div><button class="secondary" onclick="loadTasks()">Refresh</button><button class="secondary" onclick="location.href='/api/export.csv'">Export CSV</button></div><div id="tasks"></div></div>
<div class="panel"><h2>ຜູ້ຊ່ວຍ TOM AI</h2><p class="muted small">ຄຳສັ່ງພາຍໃນລະບົບ (ບໍ່ແມ່ນ LLM ອອນລາຍ)</p><div class="row"><input id="cmd" placeholder="ພິມ: ຊ່ວຍ / ລາຍງານ / ເພີ່ມວຽກ: ..."><button onclick="command()">ສົ່ງ</button></div><p id="reply"></p></div></section>
<footer class="muted small">TOM AI • ຂໍ້ມູນໃນ workspace ນີ້ໃຊ້ສຳລັບວຽກ TOM AI ເທົ່ານັ້ນ.</footer></main>
<script>
let csrf='',needsSetup=false;
async function api(url,opts={}){opts.headers={...(opts.headers||{}),'Content-Type':'application/json'};if(csrf)opts.headers['X-CSRF-Token']=csrf;let r=await fetch(url,opts);let d=await r.json().catch(()=>({}));if(!r.ok)throw Error(d.error||'Request failed');return d}
async function boot(){try{let me=await api('/api/me');if(me.authenticated){csrf=me.csrf;showApp(me.username);return}let s=await api('/api/setup-status');needsSetup=s.needs_setup;document.getElementById('authTitle').textContent=needsSetup?'ຕັ້ງຄ່າ TOM AI':'ເຂົ້າລະບົບ';document.getElementById('authHelp').textContent=needsSetup?'ສ້າງບັນຊີເຈົ້າຂອງຄັ້ງທຳອິດ. ຈື່ລະຫັດຜ່ານໄວ້.':'ໃຊ້ບັນຊີ TOM AI ຂອງເຈົ້າ.';document.getElementById('authBtn').textContent=needsSetup?'ສ້າງບັນຊີ':'ເຂົ້າລະບົບ';}catch(e){document.getElementById('authMsg').textContent='ບໍ່ສາມາດເຊື່ອມ Server: '+e.message}}
async function authSubmit(){let u=username.value,p=password.value;try{let d=await api(needsSetup?'/api/setup':'/api/login',{method:'POST',body:JSON.stringify({username:u,password:p})});csrf=d.csrf;showApp(d.username)}catch(e){authMsg.textContent=e.message}}
function showApp(u){auth.classList.add('hidden');app.classList.remove('hidden');userbar.classList.remove('hidden');who.textContent=u;loadTasks()}
async function logout(){try{await api('/api/logout',{method:'POST'})}finally{location.reload()}}
async function loadTasks(){try{let d=await api('/api/tasks');counts.textContent=d.tasks.length+' ວຽກ';tasks.innerHTML='';for(let t of d.tasks){let el=document.createElement('div');el.className='task';let top=document.createElement('div');top.className='tasktop';let title=document.createElement('strong');title.textContent=t.title;let meta=document.createElement('span');meta.className='tag';meta.textContent=(t.priority==='high'?'ດ່ວນ':t.priority==='low'?'ຕ່ຳ':'ປົກກະຕິ')+' • '+(t.status==='done'?'ສຳເລັດ':t.status==='doing'?'ກຳລັງເຮັດ':'ລໍຖ້າ');top.append(title,meta);el.append(top);if(t.detail){let p=document.createElement('p');p.className='muted';p.textContent=t.detail;el.append(p)}let actions=document.createElement('div');actions.className='row';for(let [label,status] of [['ລໍຖ້າ','todo'],['ກຳລັງເຮັດ','doing'],['ສຳເລັດ','done']]){let b=document.createElement('button');b.className='secondary';b.textContent=label;b.onclick=()=>patchTask(t.id,{status});actions.append(b)}let del=document.createElement('button');del.className='danger';del.textContent='ລຶບ';del.onclick=()=>removeTask(t.id);actions.append(del);el.append(actions);tasks.append(el)}}catch(e){tasks.textContent=e.message}}
async function addTask(){try{await api('/api/tasks',{method:'POST',body:JSON.stringify({title:title.value,detail:detail.value,priority:priority.value})});title.value='';detail.value='';loadTasks()}catch(e){alert(e.message)}}
async function patchTask(id,d){try{await api('/api/tasks/'+id,{method:'PATCH',body:JSON.stringify(d)});loadTasks()}catch(e){alert(e.message)}}
async function removeTask(id){if(!confirm('ຢືນຢັນລຶບວຽກນີ້?'))return;try{await api('/api/tasks/'+id,{method:'DELETE'});loadTasks()}catch(e){alert(e.message)}}
async function command(){try{let d=await api('/api/command',{method:'POST',body:JSON.stringify({text:cmd.value})});reply.textContent=d.reply;loadTasks()}catch(e){reply.textContent=e.message}}
if('serviceWorker' in navigator){window.addEventListener('load',()=>navigator.serviceWorker.register('/sw.js').catch(()=>{}));}\nboot();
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
