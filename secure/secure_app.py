# Hardened version
import sqlite3, re, secrets, time
from werkzeug.security import generate_password_hash, check_password_hash
from flask import Flask, request, session, redirect, render_template, abort

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)                   # FIX: strong random key
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SECURE=True,
                  SESSION_COOKIE_SAMESITE="Lax", PERMANENT_SESSION_LIFETIME=900)
fails = {}

def csrf_token():
    return session.setdefault("csrf", secrets.token_hex(16))
app.jinja_env.globals["csrf_token"] = csrf_token

@app.before_request
def check_csrf():                                        # FIX: CSRF
    if request.method == "POST" and request.form.get("csrf") != session.get("csrf"):
        abort(400)

from werkzeug.serving import WSGIRequestHandler
WSGIRequestHandler.version_string = lambda self: "Hospital"   # FIX: hide server version

@app.after_request
def security_headers(r):                                      # FIX: security headers
    r.headers["Content-Security-Policy"] = ("default-src 'self'; style-src 'sha256-fmAC//BtSqWPm1WJFvM1KOgxkH4pVF1iDVIcdl6DKDo='; "
        "frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
    r.headers["X-Frame-Options"] = "DENY"
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["Strict-Transport-Security"] = "max-age=31536000"
    r.headers["Cache-Control"] = "no-store"
    return r

def q(sql, args=()):
    con = sqlite3.connect("hospital.db"); con.row_factory = sqlite3.Row
    rows = con.execute(sql, args).fetchall(); con.commit(); con.close()
    return rows

def init_db():
    q("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT, specialty TEXT)")
    q("CREATE TABLE IF NOT EXISTS appointments(id INTEGER PRIMARY KEY, patient_id INT, doctor_id INT, date TEXT, reason TEXT, status TEXT DEFAULT 'Pending')")
    if not q("SELECT 1 FROM users"):
        for u, r, s in [("dr_sara","doctor","Cardiology"),("dr_omar","doctor","Dentistry"),("ahmed","patient",""),("mona","patient","")]:
            q("INSERT INTO users(username,password,role,specialty) VALUES(?,?,?,?)", (u,generate_password_hash("Hosp@2026!"),r,s))
        q("INSERT INTO appointments(patient_id,doctor_id,date,reason) VALUES(3,1,'2027-01-05','Chest pain'),(4,2,'2027-01-06','Toothache')")

@app.route("/")
def home():
    if "uid" not in session: return redirect("/login")
    col = "doctor_id" if session["role"] == "doctor" else "patient_id"
    rows = q(f"SELECT * FROM appointments WHERE {col}=?", (session["uid"],))
    return render_template("home.html", rows=rows)

@app.route("/register", methods=["GET","POST"])
def register():
    msg = ""
    if request.method == "POST":
        u, p = request.form["username"], request.form["password"]
        try:   # FIX: strong policy + hashing
            if not re.fullmatch(r"(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}", p):
                raise ValueError
            q("INSERT INTO users(username,password,role) VALUES(?,?,'patient')", (u,generate_password_hash(p)))
            return redirect("/login")
        except sqlite3.IntegrityError: msg = "Username already exists"
        except ValueError: msg = "Use 8+ chars: upper, lower, number, symbol"
    return render_template("auth.html", title="Register", msg=msg)

@app.route("/login", methods=["GET","POST"])
def login():
    msg = ""
    if request.method == "POST":
        u, p = request.form["username"], request.form["password"]
        count, last = fails.get(u, (0, 0))               # FIX: lockout
        if count >= 5 and time.time() - last < 300:
            return render_template("auth.html", title="Login", msg="Locked. Try again in 5 minutes")
        r = q("SELECT * FROM users WHERE username=?", (u,))   # FIX: prepared statement
        if r and check_password_hash(r[0]["password"], p):
            fails.pop(u, None); session.clear(); session.permanent = True
            session.update(uid=r[0]["id"], user=r[0]["username"], role=r[0]["role"])
            return redirect("/")
        fails[u] = (count + 1, time.time())
        msg = "Wrong username or password"
    return render_template("auth.html", title="Login", msg=msg)

@app.route("/logout")
def logout():
    session.clear(); return redirect("/login")

@app.route("/search")
def search():
    if "uid" not in session: return redirect("/login")
    s = request.args.get("q", "")
    rows = q("SELECT username, specialty FROM users WHERE role='doctor' AND specialty LIKE ?", (f"%{s}%",))
    return render_template("search.html", rows=rows)

@app.route("/book", methods=["GET","POST"])
def book():
    if session.get("role") != "patient": return redirect("/")
    if request.method == "POST":
        f = request.form
        q("INSERT INTO appointments(patient_id,doctor_id,date,reason) VALUES(?,?,?,?)", (session["uid"],f["doctor"],f["date"],f["reason"]))
        return redirect("/")
    return render_template("book.html", doctors=q("SELECT * FROM users WHERE role='doctor'"))

@app.route("/appointment/<int:i>")
def appointment(i):
    if "uid" not in session: return redirect("/login")
    r = q("SELECT * FROM appointments WHERE id=?", (i,))
    if not r: abort(404)
    if session["uid"] not in (r[0]["patient_id"], r[0]["doctor_id"]): abort(403)   # FIX: IDOR
    return render_template("appointment.html", a=r[0])

@app.route("/admin", methods=["GET","POST"])
def admin():
    if session.get("role") != "doctor": abort(403)           # FIX: role check
    if request.method == "POST":
        q("UPDATE appointments SET status=? WHERE id=? AND doctor_id=?", (request.form["status"], request.form["id"], session["uid"]))
    return render_template("admin.html", rows=q("SELECT * FROM appointments WHERE doctor_id=?", (session["uid"],)))

if __name__ == "__main__":
    init_db(); app.run(host="127.0.0.1", port=5001, ssl_context="adhoc")   # FIX: HTTPS
