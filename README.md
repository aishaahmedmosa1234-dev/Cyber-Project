# Hospital Appointment Portal (Cybersecurity Basics)
**Use `insecure/` on your own machine only.**

Run: `cd insecure` (or `cd secure`), `pip install -r requirements.txt`, `python app.py`
- insecure: http://127.0.0.1:5000 (users dr_sara, dr_omar, ahmed, mona / 123456)
- secure: https://127.0.0.1:5001 (same users / Hosp@2026!, accept the self-signed certificate warning)

| # | Vulnerability | Where | Fix |
|---|---|---|---|
| 1 | SQL injection | /login, /search?q= | Prepared statements |
| 2 | Plain-text/weak passwords, brute force | register, login | Hashing, policy, lockout |
| 3 | IDOR | /appointment/<id> | Owner check |
| 4 | Broken access control | /admin | Server-side role check |
| 5 | Stored XSS | appointment reason | Output escaping |
| 6 | CSRF | POST forms | CSRF token |

Also hardened: random secret key, secure cookies, HTTPS.
