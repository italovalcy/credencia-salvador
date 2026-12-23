import csv, io, os, re, secrets, sqlite3, time
from pathlib import Path
from datetime import datetime, timezone, timedelta
from functools import wraps
from hashlib import sha256
from types import SimpleNamespace
import pyotp, qrcode, qrcode.image.svg
from cryptography.fernet import Fernet
from flask import (
    Flask,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    Response,
)
from flask_login import (
    LoginManager,
    UserMixin,
    current_user as user,
    login_required,
    login_user,
    logout_user,
)
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import generate_password_hash, check_password_hash

root = Path(os.getenv("DATA", "data"))
root.mkdir(exist_ok=True)
key = root / "key"
if not key.exists():
    key.write_bytes(Fernet.generate_key())
    key.chmod(0o600)
cipher = Fernet(key.read_bytes())
secure = os.getenv("SECURE") == "1"
app = Flask(__name__)
app.config.update(
    SECRET_KEY=sha256(b"flask" + key.read_bytes()).digest(),
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=secure,
    MAX_CONTENT_LENGTH=32768,
    WTF_CSRF_TIME_LIMIT=None,
)
instance = sha256(key.read_bytes()).hexdigest()[:12]
app.config["SESSION_COOKIE_NAME"] = "portal_" + instance
phone_cookie = "device_" + instance
manager = LoginManager(app)
manager.login_view = "login"
CSRFProtect(app)
roles = ["Cidadão", "Operador", "Admin"]
ids = ["cidadao01", "operador02", "admin01"]
states = ["Aguardando aprovação", "Aprovado", "Rejeitado"]
methods = ["TOTP virtual", "Push", "Correspondência numérica", "TOTP real"]
now = lambda: int(time.time())
token = lambda: secrets.token_urlsafe(32)
digest = lambda v: sha256(v.encode()).hexdigest()


def sql(query, *args):
    if "db" not in g:
        g.db = sqlite3.connect(root / "portal.db", timeout=10)
        g.db.row_factory = sqlite3.Row
    return g.db.execute(query, args)


def one(*args):
    return sql(*args).fetchone()


@app.teardown_appcontext
def close(error):
    if "db" in g:
        if not error:
            g.db.commit()
        g.db.close()


def new(uid, name, pw, r):
    sql(
        "insert into users(id,name,pw,role) values(?,?,?,?)",
        uid,
        name,
        generate_password_hash(pw),
        r,
    )
    sql(
        "insert into sessions values(?,?,?,?,'Firefox / Linux · atividade',0)",
        token(),
        uid,
        now() - 600,
        now() + 7200,
    )


def ensure_history_export():
    sql("""
        INSERT INTO logs (t,uid,ip,event,result,ref)
        SELECT t+20,uid,ip,'Exportação CSV','Sucesso',ref FROM logs
        WHERE uid='operador02' AND ip='203.0.113.77' AND ref='hist077'
          AND event='Consulta CR-007' AND result='Sucesso'
          AND NOT EXISTS (
            SELECT 1 FROM logs WHERE uid='operador02' AND ip='203.0.113.77'
            AND ref='hist077' AND event='Exportação CSV'
          )
        LIMIT 1
    """)


def init():
    sql(
        """create table if not exists users(id text primary key,name,pw,role,off default 0,m default '',secret,last default -1,device,staged,stage_until,pair,pair_until,seed default 0)"""
    )
    sql(
        "create table if not exists sessions(sid primary key,uid,start,until,agent,rev)"
    )
    sql(
        "create table if not exists challenges(cid primary key,uid,m,num,created,until,status,fake,agent,tries default 0)"
    )
    sql("create table if not exists logs(t,uid,ip,event,result,ref)")
    sql(
        'create table if not exists records(n integer primary key,owner unique,name,car,avatar,job,s default 0,reason default "")'
    )
    ensure_history_export()
    if one("select 1 from users"):
        return
    for i, v in enumerate(ids):
        new(v, ["Ana Luz", "João Reis", "Lia Melo"][i], "carnaval", i)
    for i in range(24):
        name = (
            ["Ana", "João", "Lia", "Ivo", "Rita", "Bia", "Caio", "Tom"][i % 8]
            + " "
            + ["Luz", "Silva", "Rocha"][i // 8]
        )
        sql(
            "insert into records(owner,name,car,avatar,job,s) values(?,?,?,?,?,?)",
            ids[0] if not i else f"externo{i}",
            name,
            "Carro " + str(i + 1),
            "👤",
            ["Fotografia", "Produção", "Som", "Imprensa"][i % 4],
            0 if i == 13 else i % 3,
        )


with app.app_context():
    init()


class Account(UserMixin, SimpleNamespace):
    pass


@manager.user_loader
def load(uid):
    row = one(
        "select u.* from users u join sessions s on u.id=s.uid where id=? and sid=? and rev=0 and until>? and off=0",
        uid,
        digest(session.get("sid", "")),
        now(),
    )
    return Account(**row) if row else None


def audit(event, result="Sucesso", uid=None, ip="192.0.2.20", ago=0, ref=None):
    sql(
        "insert into logs values(?,?,?,?,?,?)",
        now() - ago,
        uid or user.id,
        ip,
        event,
        result,
        ref or digest(session.get("sid") or session.get("pending", ""))[:8],
    )


def allowed(*rs):
    def decorator(fn):
        @wraps(fn)
        @login_required
        def wrap(*a, **k):
            if user.role not in rs:
                audit(request.path, "Negado")
                g.db.commit()
                abort(403)
            return fn(*a, **k)

        return wrap

    return decorator


@app.template_filter()
def hora(t):
    return datetime.fromtimestamp(t, timezone(timedelta(hours=-3))).strftime(
        "%d/%m %H:%M:%S"
    )


@app.context_processor
def context():
    links = []
    if user.is_authenticated:
        links = (
            [("/audit", "Auditoria"), ("/accounts", "Contas")]
            if user.role == 2
            else [("/mine", "Meu pedido")]
            + ([("/queue", "Credenciamentos")] if user.role else [])
        )
        links.extend([("/security", "Segurança"), ("/sessions", "Sessões")])
    return dict(roles=roles, ids=ids, states=states, methods=methods, links=links)


@app.after_request
def headers(r):
    r.headers["Cache-Control"] = "no-store"
    r.headers["X-Content-Type-Options"] = "nosniff"
    return r


def back(path, msg):
    flash(msg)
    return redirect(path)


def agent():
    a = request.user_agent.string
    return " / ".join(
        next((s for s in group if s in a), "Outro")
        for group in [
            ("Firefox", "Edg", "Chrome", "Safari"),
            ("Android", "iPhone", "Windows", "Macintosh", "Linux"),
        ]
    )


def field(k, size=80):
    v = request.form.get(k, "").strip()
    if not 0 < len(v) <= size:
        abort(400)
    return v


@app.get("/health")
def health():
    return "ok"


@app.get("/")
def home():
    return redirect(
        ["/mine", "/queue", "/audit"][user.role] if user.is_authenticated else "/login"
    )


@app.route("/register", methods=["GET", "POST"])
def register():
    admin = user.is_authenticated and user.role == 2
    if user.is_authenticated and not admin:
        abort(403)
    if request.method == "POST":
        uid = field("uid")
        r = int(request.form.get("role", "0")) if admin else 0
        if (
            r not in range(3)
            or not re.fullmatch("[a-z0-9_]{3,30}", uid)
            or one("select id from users where id=?", uid)
        ):
            return back("/register", "Usuário inválido ou indisponível.")
        new(uid, field("name"), field("pw"), r)
        audit("Conta criada · " + uid, uid=user.id if admin else uid)
        return back("/accounts" if admin else "/login", "Conta criada.")
    return render_template("login.html", register=True)


def matching_number(uid):
    # O registro da senha já abriu a transação de escrita deste login.
    last = one(
        "select num from challenges where uid=? and m=? and fake=0 "
        "order by rowid desc limit 1",
        uid,
        methods[2],
    )
    previous = int(last["num"]) if last else 0
    if not 1000 <= previous <= 9999:
        return str(1000 + secrets.randbelow(9000))
    # Mapeia 8999 resultados para o intervalo sem o número anterior.
    value = 1000 + secrets.randbelow(8999)
    return str(value + 1 if value >= previous else value)


def challenge(uid, m, fake=0):
    cid = token()
    sql(
        "insert into challenges values(?,?,?,?,?,?,?,?,?,0)",
        digest(cid),
        uid,
        m,
        matching_number(uid) if m == methods[2] else "",
        now() + 6 * fake,
        now() + 90 + 6 * fake,
        "Pendente",
        fake,
        "Firefox / Linux" if fake else agent(),
    )
    if not fake:
        session["pending"] = cid
    audit("Solicitação " + m, "Pendente", uid, ref=digest(cid)[:8])


def enter(uid):
    row = one("select * from users where id=? and off=0", uid)
    if not row:
        abort(403)
    session.pop("pending", None)
    session["sid"] = token()
    session["authenticated_at"] = now()
    sql(
        "insert into sessions values(?,?,?,?,?,0)",
        digest(session["sid"]),
        uid,
        now(),
        now() + 7200,
        agent(),
    )
    login_user(Account(**row))
    session["authenticated_method"] = row["m"]
    if (
        uid == ids[1]
        and sql("update users set seed=1 where id=? and seed=0", uid).rowcount
    ):
        for i in range(36):
            audit(
                ["Login", "Consulta CR-008", "Logout"][i % 3],
                uid="operador01",
                ip="192.0.2.10",
                ago=1900 - i * 37,
                ref="hist" + str(i // 3),
            )
        audit("Senha", "Falha", uid, ago=1200, ref="habitual")
        audit("Login", uid=uid, ago=1190, ref="habitual")
        for i in range(9):
            audit(
                ("Senha" if i < 7 else "Login" if i == 7 else "Consulta CR-007"),
                "Falha" if i < 7 else "Sucesso",
                uid,
                "203.0.113.77",
                900 - i * 16 - i % 3,
                "hist077",
            )
        ensure_history_export()
        challenge(uid, "Push", 1)
        flash("Observe o celular virtual durante a atividade.")
    audit("Login", uid=uid)
    return redirect("/")


@app.route("/login", methods=["GET", "POST"])
def login():
    if user.is_authenticated:
        return redirect("/")
    if request.method == "GET":
        return render_template("login.html")
    uid = field("uid")
    if (
        one(
            "select count(*) from logs where uid=? and event='Senha' and result='Falha' and t>?",
            uid,
            now() - 60,
        )[0]
        >= 6
    ):
        return back("/login", "Limite de tentativas. Aguarde um minuto.")
    row = one("select * from users where id=? and off=0", uid)
    if not row or not check_password_hash(row["pw"], field("pw")):
        audit("Senha", "Falha", uid)
        return back("/login", "Credenciais inválidas ou conta desativada.")
    session.pop("pending", None)
    audit("Senha", uid=uid)
    if not row["m"]:
        return enter(uid)
    challenge(uid, row["m"])
    return redirect("/verify")


@app.post("/logout")
@login_required
def logout():
    audit("Logout")
    sql("update sessions set rev=1 where sid=?", digest(session["sid"]))
    logout_user()
    session.pop("sid", None)
    return redirect("/")


def encrypted():
    return cipher.encrypt(pyotp.random_base32().encode())


def totp(data):
    return pyotp.TOTP(cipher.decrypt(data).decode())


def accepted(data, value, t=None):
    return (
        data
        and re.fullmatch("[0-9]{6}", value)
        and totp(data).verify(value, for_time=t or now())
    )


def device():
    return one(
        "select * from users where device=? and off=0",
        digest(request.cookies.get(phone_cookie, "")),
    )


def waiting_for_phone():
    pair = session.get("pair")
    return bool(pair and user.pair == digest(pair) and user.pair_until >= now())


@app.get("/security/phone")
@login_required
def pairing_status():
    d = device()
    return jsonify(paired=bool(d and d["id"] == user.id), waiting=waiting_for_phone())


@app.route("/security", methods=["GET", "POST"])
@login_required
def security():
    if request.method == "POST":
        action = field("action")
        if action == "profile":
            sql("update users set name=? where id=?", field("name"), user.id)
            audit("Perfil atualizado")
            return back("/security", "Nome atualizado.")
        if user.m and (
            now() - session.get("authenticated_at", 0) > 600
            or session.get("authenticated_method") != user.m
        ):
            return back(
                "/security",
                "Saia e entre com o fator atual antes de alterar a segurança.",
            )
        if not check_password_hash(user.pw, field("pw")):
            return back("/security", "Senha incorreta.")
        if action == "pair":
            ident = token()
            sql(
                "update users set pair=?,pair_until=? where id=?",
                digest(ident),
                now() + 120,
                user.id,
            )
            session["pair"] = ident
            return redirect("/security")
        if action == "stage":
            m = field("m")
            if m not in methods:
                abort(400)
            if m != methods[3] and (not device() or device()["id"] != user.id):
                return back("/security", "Vincule primeiro o celular virtual.")
            sql(
                "update users set staged=?,stage_until=? where id=?",
                encrypted(),
                now() + 180,
                user.id,
            )
            session["stage"] = m
            return redirect("/security")
        if action == "disable":
            sql(
                "update users set m='',secret=null,staged=null,device=null,pair=null where id=?",
                user.id,
            )
        elif action == "confirm":
            m = session.get("stage")
            if m != methods[3] and (not device() or device()["id"] != user.id):
                return back("/security", "Vincule o celular novamente.")
            if not m or not user.staged or user.stage_until < now():
                return back("/security", "Configuração expirada.")
            if m.startswith("TOTP") and not accepted(user.staged, field("otp")):
                return back("/security", "Código inválido. Tente novamente.")
            sql(
                "update users set m=?,secret=staged,last=?,staged=null where id=?",
                m,
                now() // 30 if m.startswith("TOTP") else -1,
                user.id,
            )
        else:
            abort(400)
        session.pop("stage", None)
        session["authenticated_method"] = "" if action == "disable" else m
        sql("update challenges set status='Cancelado' where uid=? and fake=0", user.id)
        audit("MFA · " + ("Desativado" if action == "disable" else m))
        return back(
            "/security",
            "Alteração salva. Para testar, saia e entre novamente. Aguarde um novo código após ativar TOTP.",
        )
    d = device()
    return render_template(
        "security.html",
        paired=d and d["id"] == user.id,
        waiting=waiting_for_phone(),
        stage=(
            session.get("stage") if user.staged and user.stage_until >= now() else None
        ),
    )


@app.get("/qr")
@login_required
def qr():
    if (
        session.get("stage") != methods[3]
        or not user.staged
        or user.stage_until < now()
    ):
        abort(403)
    uri = totp(user.staged).provisioning_uri(
        user.id + "@carnaval.test", issuer_name="Credencia Salvador"
    )
    return Response(
        qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage).to_string(),
        mimetype="image/svg+xml",
    )


@app.route("/verify", methods=["GET", "POST"])
def verify():
    cid = digest(session.get("pending", ""))
    c = one("select * from challenges where cid=? and fake=0", cid)
    if not c:
        return redirect("/")
    uid = c["uid"]
    if c["status"] == "Expirado":
        session.pop("pending", None)
        return back("/login", "Solicitação expirada.")
    if c["until"] <= now() or request.form.get("cancel"):
        result = "Cancelado" if request.form.get("cancel") else "Expirado"
        sql("update challenges set status=? where cid=?", result, cid)
        audit(c["m"], result, uid)
        session.pop("pending", None)
        return back("/", result)
    if request.method == "POST":
        if c["m"].startswith("TOTP"):
            row = one("select * from users where id=?", uid)
            step = now() // 30
            if c["status"] != "Pendente":
                return back("/login", "Solicitação encerrada.")
            if (
                not accepted(row["secret"], field("otp"), step * 30)
                or not sql(
                    "update users set last=? where id=? and last<? and secret=?",
                    step,
                    uid,
                    step,
                    row["secret"],
                ).rowcount
            ):
                sql(
                    "update challenges set tries=tries+1,status=case when tries>=4 then 'Negado' else status end where cid=?",
                    cid,
                )
                audit("TOTP", "Falha", uid)
                return back("/verify", "Código inválido ou já usado.")
            sql(
                "update challenges set status='Aprovado' where cid=? and status='Pendente'",
                cid,
            )
            audit("TOTP", uid=uid)
        if sql(
            "update challenges set status='Usado' where cid=? and status='Aprovado' and until>?",
            cid,
            now(),
        ).rowcount:
            return enter(uid)
    if c["status"] not in ("Pendente", "Aprovado"):
        session.pop("pending", None)
        return back("/login", "Acesso recusado.")
    return render_template("verify.html", c=c, remaining=c["until"] - now())


@app.get("/phone")
def phone():
    return render_template("phone.html")


@app.post("/phone/state")
def phone_state():
    for old in sql(
        "select * from challenges where until<=? and status='Pendente'", now()
    ).fetchall():
        if sql(
            "update challenges set status='Expirado' where cid=? and status='Pendente'",
            old["cid"],
        ).rowcount:
            audit(old["m"], "Expirado", old["uid"], ref=old["cid"][:8])
    pair = session.get("pair")
    if (
        pair
        and user.is_authenticated
        and user.pair == digest(pair)
        and user.pair_until >= now()
    ):
        key = token()
        if sql(
            "update users set device=?,pair=null where id=? and pair=?",
            digest(key),
            user.id,
            digest(pair),
        ).rowcount:
            session.pop("pair", None)
            r = jsonify(wait=True)
            r.set_cookie(
                phone_cookie, key, httponly=True, secure=secure, samesite="Strict"
            )
            return r
    d = device()
    fake = user.id if user.is_authenticated else ""
    c = one(
        """select * from challenges where status='Pendente' and created<=? and until>? and
    ((fake=1 and uid=?) or (fake=0 and uid=? and m in (?,?))) order by fake,created desc limit 1""",
        now(),
        now(),
        fake,
        d["id"] if d else "",
        *methods[1:3],
    )
    if c:
        return jsonify(
            id=c["uid"],
            cid=c["cid"],
            agent=c["agent"],
            time=hora(c["created"]),
            number=c["m"] == methods[2],
        )
    if not d:
        return jsonify(id="Sem vínculo")
    data = (
        d["staged"]
        if d["stage_until"]
        and d["stage_until"] >= now()
        and session.get("stage") == methods[0]
        else None
    )
    data = data or (d["secret"] if d["m"] == methods[0] else None)
    return jsonify(
        id=d["id"], code=totp(data).at(now()) if data else None, left=30 - now() % 30
    )


@app.post("/phone/respond")
def respond():
    c = one(
        "select * from challenges where cid=? and status='Pendente' and until>? and created<=?",
        field("cid"),
        now(),
        now(),
    )
    if not c:
        return "Solicitação expirada."
    d = device()
    if c["fake"]:
        if not user.is_authenticated or user.id != c["uid"]:
            abort(403)
    elif not d or d["id"] != c["uid"] or c["m"] not in methods[1:3]:
        abort(403)
    ok = request.form.get("answer") == "yes" and (
        c["m"] != methods[2] or request.form.get("number") == c["num"]
    )
    result = "Aprovado" if ok else "Negado"
    if not sql(
        "update challenges set status=? where cid=? and status='Pendente'",
        result,
        c["cid"],
    ).rowcount:
        abort(409)
    audit("Push simulado" if c["fake"] else c["m"], result, c["uid"], ref=c["cid"][:8])
    return (
        "Solicitação inesperada simulada. Nenhum acesso concedido."
        if c["fake"]
        else result
    )


@app.route("/mine", methods=["GET", "POST"])
@allowed(0, 1)
def mine():
    x = one("select * from records where owner=?", user.id)
    if request.method == "POST":
        if x and x["s"] == 1:
            abort(403)
        sql(
            """insert into records(owner,name,car,avatar,job) values(?,?,?,?,?)
        on conflict(owner) do update set name=excluded.name,car=excluded.car,avatar=excluded.avatar,
        job=excluded.job,s=0,reason='' where s!=1""",
            user.id,
            field("name"),
            request.form.get("car", "")[:60],
            field("avatar", 5),
            field("job", 300),
        )
        audit(
            "Atualização CR-%03d"
            % one("select n from records where owner=?", user.id)[0]
        )
        return back("/mine", "Pedido enviado para análise.")
    return render_template("records.html", x=x, mine=True)


@app.get("/queue")
@app.get("/csv")
@allowed(1)
def queue():
    q = request.args.get("q", "")[:80]
    s = request.args.get("s", "")
    rows = sql(
        "select * from records where (name like ? or printf('CR-%03d',n) like ?) and (?='' or cast(s as text)=?)",
        "%" + q + "%",
        "%" + q + "%",
        s,
        s,
    ).fetchall()
    if request.path == "/csv":
        stream = io.StringIO()
        writer = csv.writer(stream, delimiter=";")
        writer.writerow(["Protocolo", "Nome", "Carro pessoal", "Estado"])
        for r in rows:
            writer.writerow(
                [
                    "'" + v if v.lstrip().startswith(("=", "+", "-", "@")) else v
                    for v in ["CR-%03d" % r["n"], r["name"], r["car"], states[r["s"]]]
                ]
            )
        audit("Exportação CSV")
        return Response(
            "\ufeff" + stream.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment; filename=credenciais.csv"},
        )
    return render_template("records.html", rows=rows, q=q, s=s)


@app.route("/queue/<int:n>", methods=["GET", "POST"])
@allowed(1)
def detail(n):
    x = one("select * from records where n=?", n)
    if not x:
        abort(404)
    if request.method == "POST":
        if x["owner"] == user.id:
            abort(403)
        s = 1 if field("decision") == "approve" else 2
        reason = field("reason", 200) if s == 2 else ""
        if not sql(
            "update records set s=?,reason=? where n=? and s=0", s, reason, n
        ).rowcount:
            abort(409)
        audit(states[s] + " CR-%03d" % n)
        return back("/queue", "Decisão registrada.")
    audit("Consulta CR-%03d" % n)
    return render_template("records.html", x=x, detail=True)


@app.route("/sessions", methods=["GET", "POST"])
@login_required
def sessions():
    sid = digest(session["sid"])
    if request.method == "POST":
        if not sql(
            "update sessions set rev=1 where rowid=? and uid=? and sid!=?",
            field("n"),
            user.id,
            sid,
        ).rowcount:
            abort(403)
        audit("Sessão revogada")
        return redirect("/sessions")
    return render_template(
        "admin.html",
        sessions=sql(
            "select rowid,* from sessions where uid=? order by start desc", user.id
        ),
        sid=sid,
        t=now(),
        logs=sql(
            "select * from logs where uid=? order by t desc,rowid desc limit 50",
            user.id,
        ),
    )


@app.route("/accounts", methods=["GET", "POST"])
@allowed(2)
def accounts():
    if request.method == "POST":
        uid = field("uid")
        if uid == user.id:
            abort(403)
        action = field("action")
        if action == "Estado":
            sql("update users set off=1-off where id=?", uid)
        if action == "Redefinir MFA":
            sql(
                "update users set m='',device=null,secret=null,staged=null,pair=null where id=?",
                uid,
            )
        sql("update sessions set rev=1 where uid=?", uid)
        sql("update challenges set status='Cancelado' where uid=?", uid)
        audit(action + " · " + uid)
        return back("/accounts", "Conta atualizada. Sessões encerradas.")
    return render_template("admin.html", accounts=sql("select * from users"))


@app.get("/audit")
@allowed(2)
def audit_view():
    q = request.args.get("q", "")[:100]
    s = request.args.get("s", "")
    minutes = request.args.get("minutes", 0, type=int)
    return render_template(
        "admin.html",
        audit=True,
        q=q,
        s=s,
        minutes=minutes,
        logs=sql(
            "select * from logs where (uid||' '||ip||' '||event||' '||ref) like ? and (?='' or result=?) and t>=? order by t desc,rowid desc",
            "%" + q + "%",
            s,
            s,
            now() - minutes * 60 if minutes in (5, 15, 60) else 0,
        ),
    )
