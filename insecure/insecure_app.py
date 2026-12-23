# WARNING: intentionally vulnerable. Run on your own machine only.
import sqlite3
from flask import Flask, request, session, redirect, render_template, abort

app = Flask(__name__)
app.secret_key = "123"                                   # weak key
app.jinja_env.globals["csrf_token"] = lambda: ""         # no CSRF protection

def q(sql, args=()):
    con = sqlite3.connect("hospital.db"); con.row_factory = sqlite3.Row
    rows = con.execute(sql, args).fetchall(); con.commit(); con.close()
    return rows

def init_db():
    q("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT, specialty TEXT)")
    q("CREATE TABLE IF NOT EXISTS appointments(id INTEGER PRIMARY KEY, patient_id INT, doctor_id INT, date TEXT, reason TEXT, status TEXT DEFAULT 'Pending')")
    if not q("SELECT 1 FROM users"):
        for u, r, s in [("dr_sara","doctor","Cardiology"),("dr_omar","doctor","Dentistry"),("ahmed","patient",""),("mona","patient","")]:
            q("INSERT INTO users(username,password,role,specialty) VALUES(?,?,?,?)", (u,"123456",r,s))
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
        try:   # VULN: any weak password, stored as plain text
            q("INSERT INTO users(username,password,role) VALUES(?,?,'patient')", (u,p))
            return redirect("/login")
        except sqlite3.IntegrityError: msg = "Username already exists"
    return render_template("auth.html", title="Register", msg=msg)

@app.route("/login", methods=["GET","POST"])
def login():
    msg = ""
    if request.method == "POST":
        u, p = request.form["username"], request.form["password"]
        # VULN: SQL injection + no brute-force protection
        r = q(f"SELECT * FROM users WHERE username='{u}' AND password='{p}'")
        if r:
            session.update(uid=r[0]["id"], user=r[0]["username"], role=r[0]["role"])
            return redirect("/")
        msg = "Wrong username or password"
    return render_template("auth.html", title="Login", msg=msg)

@app.route("/logout")
def logout():
    session.clear(); return redirect("/login")

@app.route("/search")
def search():
    if "uid" not in session: return redirect("/login")
    s = request.args.get("q", "")
    # VULN: SQL injection (sqlmap target)
    rows = q(f"SELECT username, specialty FROM users WHERE role='doctor' AND specialty LIKE '%{s}%'")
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
    r = q("SELECT * FROM appointments WHERE id=?", (i,))     # VULN: IDOR, no owner check
    if not r: abort(404)
    return render_template("appointment.html", a=r[0])

@app.route("/admin", methods=["GET","POST"])
def admin():
    if "uid" not in session: return redirect("/login")       # VULN: no role check
    if request.method == "POST":
        q("UPDATE appointments SET status=? WHERE id=?", (request.form["status"], request.form["id"]))
    return render_template("admin.html", rows=q("SELECT * FROM appointments"), users=q("SELECT * FROM users"))

if __name__ == "__main__":
    init_db(); app.run(host="127.0.0.1", port=5000)
