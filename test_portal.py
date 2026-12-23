"""Execute como processo separado com python test_portal.py."""

import tempfile, os, unittest
from unittest.mock import patch

tmp = tempfile.TemporaryDirectory()
os.environ["DATA"] = tmp.name
import app as a

if str(a.root) != tmp.name:
    raise RuntimeError("Execute os testes em processo isolado")

a.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
pw = "carnaval"


class Tests(unittest.TestCase):
    def setUp(self):
        with a.app.app_context():
            for table in ("users", "sessions", "challenges", "logs", "records"):
                a.sql("delete from " + table)
            a.init()
        self.c = a.app.test_client()
        self.login(0)

    def post(self, url, **kw):
        return self.c.post(url, data=kw)

    def login(self, r):
        return self.post("/login", uid=a.ids[r], pw=pw)

    def test_request_isolation(self):
        self.post("/logout")
        self.login(1)
        with patch.object(a, "now", return_value=a.now() + 8):
            c = self.post("/phone/state").json
            self.post("/phone/respond", cid=c["cid"], answer="yes")
            self.post("/logout")
            self.post("/verify")
            self.assertEqual(self.c.get("/queue").status_code, 302)

    def test_synthetic_export(self):
        self.post("/logout")
        self.login(1)
        with a.app.app_context():
            for existing in (False, True):
                if existing:
                    a.sql(
                        "delete from logs where ref='hist077' and event='Exportação CSV'"
                    )
                    a.init()
                    a.init()
                rows = a.sql(
                    "select * from logs where ref='hist077' and uid='operador02' and ip='203.0.113.77' order by t"
                ).fetchall()
                self.assertEqual(len(rows), 10)
                self.assertEqual(
                    [r["event"] for r in rows[-3:]],
                    ["Login", "Consulta CR-007", "Exportação CSV"],
                )
                self.assertEqual(rows[-1]["result"], "Sucesso")
                self.assertEqual(rows[-1]["t"] - rows[-2]["t"], 20)

    def test_access(self):
        for path in ["/audit", "/accounts", "/queue", "/csv", "/queue/1"]:
            self.assertEqual(self.c.get(path).status_code, 403)
        self.post("/logout")
        self.login(1)
        self.assertEqual(self.c.get("/csv").status_code, 200)
        self.post("/mine", name="Maria", job="Som", avatar="👤")
        self.assertEqual(self.post("/queue/25", decision="approve").status_code, 403)
        self.assertEqual(self.post("/queue/14", decision="approve").status_code, 302)
        self.assertEqual(self.post("/queue/14", decision="approve").status_code, 409)
        self.post("/logout")
        self.login(2)
        self.assertEqual(self.c.get("/csv").status_code, 403)
        self.assertEqual(self.c.get("/audit").status_code, 200)

    def test_revocation(self):
        second = a.app.test_client()
        second.post("/login", data=dict(uid=a.ids[0], pw=pw))
        with second.session_transaction() as s:
            sid = a.digest(s["sid"])
        with a.app.app_context():
            n = a.one("select rowid from sessions where sid=?", sid)[0]
        self.post("/sessions", n=n)
        self.assertEqual(second.get("/mine").status_code, 302)
        self.assertEqual(self.c.get("/mine").status_code, 200)

    def test_totp(self):
        self.post("/security", action="stage", m=a.methods[3], pw=pw)
        self.assertIn(b"<svg", self.c.get("/qr").data)
        self.post("/security", action="pair", pw=pw)
        self.post("/phone/state")
        self.post("/security", action="stage", m=a.methods[0], pw=pw)
        otp = self.post("/phone/state").json["code"]
        self.post("/security", action="confirm", pw=pw, otp=otp)
        self.post("/logout")
        self.assertEqual(self.login(0).location, "/verify")
        self.assertEqual(self.post("/verify", otp=otp).location, "/verify")
        self.assertEqual(self.c.get("/mine").status_code, 302)
        with patch.object(a, "now", return_value=a.now() + 30):
            code = self.post("/phone/state").json["code"]
            self.assertEqual(self.post("/verify", otp=code).location, "/")
            self.assertEqual(self.c.get("/mine").status_code, 200)

    def test_matching(self):
        self.post("/security", action="pair", pw=pw)
        self.post("/phone/state")
        self.post("/security", action="stage", pw=pw, m=a.methods[2])
        self.post("/security", action="confirm", pw=pw)
        for correct in (False, True):
            self.post("/logout")
            with patch.object(a.secrets, "randbelow", return_value=4050):
                self.login(0)
            c = self.post("/phone/state").json
            with a.app.app_context():
                n = a.one("select num from challenges where cid=?", c["cid"])[0]
            self.assertEqual(n, "5051" if correct else "5050")
            self.assertIn(n, self.c.get("/verify").text)
            self.post(
                "/phone/respond",
                cid=c["cid"],
                answer="yes",
                number=n if correct else "5052",
            )
            self.post("/verify")
            self.assertEqual(self.c.get("/mine").status_code, 200 if correct else 302)
        self.post("/security", action="disable", pw=pw)


if __name__ == "__main__":
    unittest.main()
