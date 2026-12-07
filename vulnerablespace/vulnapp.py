#!/usr/bin/env python3
# vulnapp.py — Talento Vivo: sitio RRHH + portal de empleados INTENCIONALMENTE vulnerable.
# Solo académico, red aislada. Ejecutar: python3 vulnapp.py -> http://localhost:8000
#
# Un solo sitio, un solo diseño: el home (templates/home_sections.html) y todos los
# módulos vulnerables comparten layout (templates/layout.html) y CSS (static/site.css).
# La capa de pentest (detección, log JSONL, reenvío al SOC, banderas) vive en pentest.py.
import base64
import html
import json
import mimetypes
import os
import pickle
import sqlite3
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

import pentest

DB = "/tmp/vulnapp.db"
LABFILES = "/tmp/labfiles"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")
IMG_DIR = os.path.join(BASE_DIR, "img")
TPL_DIR = os.path.join(BASE_DIR, "templates")
PORT = int(os.environ.get("PORT", "8000"))

_issued = set()   # cookies emitidas por /login: lo que no esté aquí fue forjado a mano
_pending = {}     # ip -> HTML de bandera que se muestra tras el redirect del login


def _tpl(name):
    with open(os.path.join(TPL_DIR, name), encoding="utf-8") as f:
        return f.read()


# ------------------------------------------------------------------ base de datos
def init_db():
    if os.path.exists(DB):
        os.remove(DB)
    con = sqlite3.connect(DB)
    cur = con.cursor()
    cur.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT)")
    cur.executemany("INSERT INTO users (username,password,role) VALUES (?,?,?)", [
        ("admin", "S3cr3tAdm1n!", "admin"),
        ("ana", "ana123", "user"),
        ("luis", "luis123", "user"),
    ])
    cur.execute("CREATE TABLE employees (id INTEGER PRIMARY KEY, name TEXT, cargo TEXT, area TEXT)")
    cur.executemany("INSERT INTO employees (name,cargo,area) VALUES (?,?,?)", [
        ("Daniel Ríos", "Director de Reclutamiento", "Selección"),
        ("Laura Jiménez", "Líder de Nómina y Cumplimiento", "Nómina"),
        ("Camilo Vargas", "Especialista en Bienestar Laboral", "Bienestar"),
        ("Marcela Pinzón", "Gerente de Cuentas", "Comercial"),
        ("Ana Torres", "Analista de Selección", "Selección"),
        ("Luis Ortega", "Analista de Nómina", "Nómina"),
    ])
    cur.execute("CREATE TABLE comments (id INTEGER PRIMARY KEY, author TEXT, body TEXT)")
    cur.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, nombre TEXT, empresa TEXT, mensaje TEXT)")
    con.commit()
    con.close()


def q(sql):
    con = sqlite3.connect(DB)
    cur = con.cursor()
    try:
        cur.execute(sql)
        rows = cur.fetchall()
        con.commit()
        return rows, None
    except Exception as e:
        return None, str(e)
    finally:
        con.close()


# ------------------------------------------------------------------ contenido "expuesto" a propósito
ROBOTS = """User-agent: *
Disallow: /admin
Disallow: /backup/
Disallow: /api/
Disallow: /portal/lab
"""

ENV_LEAK = """# .env de produccion — NO PUBLICAR
APP_ENV=production
SECRET_KEY=tv-lab-0000-no-es-real
DB_URL=sqlite:////tmp/vulnapp.db
ADMIN_USER=admin
ADMIN_PASS=S3cr3tAdm1n!
"""

GIT_CONFIG = """[core]
\trepositoryformatversion = 0
[remote "origin"]
\turl = git@github.com:talentovivo/portal-empleados.git
"""

NEUTRAL = {  # descripción "de cara al empleado" (sin pistas) de cada módulo del portal
    "/login": "Ingresa con tu usuario corporativo.",
    "/search": "Encuentra a tus compañeros por nombre.",
    "/profile?id=1": "Consulta los datos de tu cuenta.",
    "/comments": "Comparte novedades con tu equipo.",
    "/file": "Descarga formatos y documentos internos.",
    "/ping": "Comprueba la conectividad de un equipo.",
    "/export": "Importa y exporta reportes de nómina.",
    "/go": "Accesos directos a sitios aliados.",
    "/#contacto": "Escríbenos desde el sitio público.",
    "/admin": "Gestión de mensajes y auditoría.",
    "/api/users": "Directorio en formato JSON para integraciones.",
    "/robots.txt": "Indexación del sitio.",
}
ICONS = {"sqli": "◆", "xss": "✎", "lfi": "▤", "cmdi": "›_", "deserial": "⇅", "redirect": "↗",
         "idor": "☰", "session": "⚿", "recon": "◎"}


# ------------------------------------------------------------------ handler
class H(BaseHTTPRequestHandler):
    server_version = "Apache/2.2.8 (Ubuntu) DAV/2"  # banner con versión vieja a propósito
    sys_version = ""
    protocol_version = "HTTP/1.0"

    def log_message(self, fmt, *args):
        pass

    # ---- infraestructura
    def _ip(self):
        # Cloudflare entrega la IP real en Cf-Connecting-Ip; ambas cabeceras se confían sin validar a propósito (log spoofing)
        xff = self.headers.get("Cf-Connecting-Ip") or self.headers.get("X-Forwarded-For")
        return xff.split(",")[0].strip() if xff else self.client_address[0]

    def _ua(self):
        return self.headers.get("User-Agent", "")

    def _session(self):
        raw = self.headers.get("Cookie", "")
        for part in raw.split(";"):
            k, _, v = part.strip().partition("=")
            if k == "session" and ":" in v:
                user, _, role = v.partition(":")
                return user, role, v
        return None

    def _flags_for(self, tags):
        return "".join(
            f'<div class="result" style="background:#E3F4E8; border-color:#A9D8B7;"><b>🏁 {pentest.FLAGS[t]}</b>'
            f' &nbsp;<span class="pill">{t}</span></div>' for t in tags if t in pentest.FLAGS)

    def _hit(self, route, payload, tags, success=True, method="GET"):
        """Registra el evento en el log de pentest; devuelve el HTML de la bandera si el ataque funcionó."""
        if not tags:
            return ""
        s = self._session()
        pentest.record(self._ip(), method, route, payload, tags, self._ua(), s[0] + ":" + s[1] if s else "")
        return self._flags_for(tags) if success else ""

    def _out(self, data, ctype="text/html; charset=utf-8", code=200, headers=()):
        if isinstance(data, str):
            data = data.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("X-Powered-By", "PHP/5.2.4")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _layout(self, title, content, code=200, headers=()):
        s = self._session()
        if s:
            cta = f'<span style="font-size:14px; color:#4B5A72;">Hola, {s[0]}</span><a class="btn btn-outline" href="/profile?id=1">Mi cuenta</a>'
        else:
            cta = '<a class="btn btn-outline" href="/login">Ingresar</a><a class="btn btn-primary" href="/#contacto">Agendar diagnóstico</a>'
        cta = f'<div style="display:flex; align-items:center; gap:12px;">{cta}</div>'
        page = (_tpl("layout.html").replace("%%TITLE%%", html.escape(title))
                .replace("%%CTA%%", cta).replace("%%CONTENT%%", content))
        self._out(page, code=code, headers=headers)

    def _page(self, title, body, code=200, flag="", headers=(), crumb=True):
        c = '<p class="crumb"><a href="/portal">Portal de empleados</a> / %s</p>' % html.escape(title) if crumb else ""
        content = (f'<div class="pt-wrap">{c}<h1 class="serif" style="font-size:40px; font-weight:500; margin:0 0 28px;">'
                   f'{html.escape(title)}</h1><div class="card panel">{body}</div>{flag}</div>')
        self._layout(title, content, code, headers)

    def _redirect(self, location, headers=()):
        self.send_response(302)
        self.send_header("Location", location)
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()

    def _read_form(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        return parse_qs(self.rfile.read(n).decode("utf-8", "replace")) if n else {}

    # ---- GET
    def do_GET(self):
        u = urlparse(self.path)
        p, params = u.path, parse_qs(u.query)
        if "xss" in pentest.detect(self._ua()):
            self._hit(p, self._ua(), ["logpoison"], success=False)
        try:
            self._route_get(p, params)
        except Exception as e:
            self._page("Error", f"<div class='result err'>{e}</div>", 500)

    def _route_get(self, p, params):
        g = lambda k, d="": params.get(k, [d])[0]

        if p == "/":
            self._layout("Inicio", _tpl("home_sections.html"))

        elif p.startswith("/static/") or p.startswith("/img/"):
            base = STATIC_DIR if p.startswith("/static/") else IMG_DIR
            rel = p.split("/", 2)[2]
            path = os.path.realpath(os.path.join(base, rel))
            if path.startswith(os.path.realpath(base) + os.sep) and os.path.isfile(path):
                with open(path, "rb") as f:
                    self._out(f.read(), mimetypes.guess_type(path)[0] or "application/octet-stream")
            else:
                self._page("404", "<p>No existe.</p>", 404, crumb=False)

        elif p == "/portal":
            cards = ""
            for route, cls, title, _ in pentest.CATALOG:
                cards += (f'<a class="card mod" href="{route}"><div class="ico">{ICONS.get(cls, "◆")}</div>'
                          f'<h3>{title}</h3><p>{NEUTRAL[route]}</p></a>')
            self._layout("Portal de empleados", f"""<div class="pt-wrap">
              <p class="tag" style="margin:0 0 12px;">Intranet</p>
              <h1 class="serif" style="font-size:44px; font-weight:500; margin:0 0 12px;">Portal de empleados</h1>
              <p style="font-size:17px; color:#4B5A72; margin:0 0 36px; max-width:620px;">Todas las herramientas internas de Talento Vivo en un solo lugar.</p>
              <div class="pt-grid">{cards}</div>
              <p class="lab-note"><a href="/portal/lab">Panel del laboratorio (instructor)</a></p></div>""")

        elif p == "/portal/lab":
            self._lab(g("reveal") == "1")

        elif p == "/login":
            self._login_form()

        elif p == "/search":
            term = g("q")
            body = (f'<form><label for="q">Nombre del compañero</label><input id="q" name="q" value="{term}">'
                    f'<button class="btn btn-primary" style="align-self:flex-start;">Buscar</button></form>')
            flag = ""
            if term:
                rows, err = q(f"SELECT name, cargo, area FROM employees WHERE name LIKE '%{term}%'")
                body += f'<p style="margin-top:18px;">Buscaste: {term}</p>'
                if err:
                    body += f'<div class="result err">{err}</div>'
                elif rows:
                    trs = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
                    body += f'<div class="result"><table class="t"><tr><th>Nombre</th><th>Cargo</th><th>Área</th></tr>{trs}</table></div>'
                tags = pentest.detect(term)
                flag = self._hit("/search", term, tags, success=bool(rows) or "xss" in tags)
            self._page("Directorio", body, flag=flag)

        elif p == "/profile":
            uid = g("id", "1")
            s = self._session()
            rows, err = q(f"SELECT id, username, password, role FROM users WHERE id = {uid}")
            if err:
                body = f"<div class='result err'>{err}</div>"
            else:
                trs = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in (rows or []))
                body = f'<div class="result"><table class="t"><tr><th>ID</th><th>Usuario</th><th>Clave</th><th>Rol</th></tr>{trs}</table></div>'
            own = None
            if s:
                r2, _ = q("SELECT id FROM users WHERE username = '%s'" % s[0].replace("'", "''"))
                own = str(r2[0][0]) if r2 else None
            tags = pentest.detect(uid)
            if own != uid and not tags:
                tags = ["idor"]  # pide un id que no es el suyo (o no tiene sesión)
            flag = _pending.pop(self._ip(), "") + self._hit("/profile", f"id={uid}", tags, success=bool(rows))
            self._page("Mi perfil", body, flag=flag)

        elif p == "/comments":
            self._comments()

        elif p == "/file":
            name = g("name")
            body = (f'<form><label for="name">Documento</label><input id="name" name="name" placeholder="ej: notas.txt" value="{name}">'
                    f'<button class="btn btn-primary" style="align-self:flex-start;">Ver</button></form>')
            flag = ""
            if name:
                try:
                    with open(os.path.join(LABFILES, unquote(name))) as f:
                        content = f.read()
                    body += f"<div class='result'><pre>{html.escape(content)[:4000]}</pre></div>"
                    ok = True
                except Exception as e:
                    body += f"<div class='result err'>{e}</div>"
                    ok = False
                tags = [t for t in pentest.detect(name) if t == "lfi"]
                flag = self._hit("/file", name, tags, success=ok)
            self._page("Documentos", body, flag=flag)

        elif p == "/ping":
            host = g("host")
            body = (f'<form><label for="host">Equipo o IP</label><input id="host" name="host" placeholder="127.0.0.1" value="{host}">'
                    f'<button class="btn btn-primary" style="align-self:flex-start;">Probar</button></form>')
            flag = ""
            if host:
                try:
                    out = subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True, text=True, timeout=5)
                    body += f"<div class='result err'>{html.escape(out.stdout + out.stderr)}</div>"
                except subprocess.TimeoutExpired:
                    body += "<div class='result err'>Tiempo agotado.</div>"
                tags = [t for t in pentest.detect(host) if t == "cmdi"]
                flag = self._hit("/ping", host, tags)
            self._page("Diagnóstico de red", body, flag=flag)

        elif p == "/export":
            self._export(g("data"), "GET")

        elif p == "/go":
            target = g("url")
            if target:
                ext = target.lower().startswith(("http://", "https://", "//"))
                self._hit("/go", target, ["redirect"] if ext else [], success=False)
                self._redirect(target)
            else:
                self._page("Enlaces externos", '<form><label for="url">Destino</label><input id="url" name="url" placeholder="https://...">'
                           '<button class="btn btn-primary" style="align-self:flex-start;">Ir</button></form>')

        elif p == "/admin":
            self._admin()

        elif p == "/api/users" or p.startswith("/api/users/"):
            tail = p[len("/api/users"):].strip("/")
            rows, err = q("SELECT id, username, password, role FROM users" + (f" WHERE id = {tail}" if tail else ""))
            data = {"error": err} if err else [dict(zip(("id", "username", "password", "role"), r)) for r in rows]
            self._hit(p, tail, pentest.detect(tail) or ["idor"], success=False)
            self._out(json.dumps(data, ensure_ascii=False), "application/json")

        elif p == "/robots.txt":
            self._hit(p, "", ["recon"], success=False)
            self._out(ROBOTS, "text/plain; charset=utf-8")
        elif p == "/.env":
            self._hit(p, "", ["exposure"], success=False)
            self._out(ENV_LEAK, "text/plain; charset=utf-8")
        elif p == "/.git/config":
            self._hit(p, "", ["exposure"], success=False)
            self._out(GIT_CONFIG, "text/plain; charset=utf-8")
        elif p == "/backup/db.sql":
            self._hit(p, "", ["exposure"], success=False)
            rows, _ = q("SELECT id, username, password, role FROM users")
            dump = "".join(f"INSERT INTO users VALUES({r[0]},'{r[1]}','{r[2]}','{r[3]}');\n" for r in rows)
            self._out("-- dump 2026-10-31\n" + dump, "text/plain; charset=utf-8")
        elif p == "/backup/":
            self._hit(p, "", ["recon"], success=False)
            self._out('<h1>Index of /backup</h1><a href="/backup/db.sql">db.sql</a>')

        else:
            self._page("404", "<p>No existe.</p>", 404, crumb=False)

    # ---- POST
    def do_POST(self):
        p = urlparse(self.path).path
        form = self._read_form()
        f = lambda k, d="": form.get(k, [d])[0]
        try:
            if p == "/login":
                user, pwd = f("username"), f("password")
                rows, err = q(f"SELECT id, username, role FROM users WHERE username = '{user}' AND password = '{pwd}'")
                tags = pentest.detect(user, pwd)
                if err:
                    self._hit("/login", user, tags, success=False, method="POST")
                    self._login_form(f"<div class='result err'>{err}</div>")
                elif rows:
                    cookie = f"{rows[0][1]}:{rows[0][2]}"
                    _issued.add(cookie)
                    _pending[self._ip()] = self._hit("/login", user, tags, method="POST")
                    self._redirect("/profile?id=" + str(rows[0][0]), [("Set-Cookie", f"session={cookie}; Path=/")])
                else:
                    if pentest.brute_force(self._ip()):
                        tags.append("bruteforce")
                    self._hit("/login", user, tags, success=False, method="POST")
                    self._login_form("<div class='result err'>Credenciales inválidas.</div>")

            elif p == "/comments":
                author, text = f("author"), f("body")
                q(f"INSERT INTO comments (author, body) VALUES ('{author}', '{text}')")
                self._hit("/comments", f"{author} | {text}", pentest.detect(author, text), success=False, method="POST")
                self._redirect("/comments")

            elif p == "/contact":
                nombre, empresa, msg = f("nombre"), f("empresa"), f("mensaje")
                _, err = q(f"INSERT INTO messages (nombre, empresa, mensaje) VALUES ('{nombre}', '{empresa}', '{msg}')")
                tags = pentest.detect(nombre, empresa, msg)
                flag = self._hit("/contact", f"{nombre} | {empresa} | {msg}", tags, method="POST")
                body = f"<p style='font-size:17px;'>Gracias, {nombre}. Recibimos tu mensaje y te responderemos en menos de 24 horas hábiles.</p>"
                if err:
                    body += f"<div class='result err'>{err}</div>"
                self._page("Mensaje recibido", body, flag=flag, crumb=False)

            elif p == "/export":
                self._export(f("data"), "POST")

            else:
                self._page("404", "<p>No existe.</p>", 404, crumb=False)
        except Exception as e:
            self._page("Error", f"<div class='result err'>{e}</div>", 500)

    # ---- módulos con más de un método
    def _login_form(self, extra=""):
        self._layout("Acceso de empleados", f"""<div class="pt-wrap"><div class="login-shell">
          <p class="tag" style="margin:0 0 12px;">Intranet</p>
          <h1 class="serif" style="font-size:36px; font-weight:500; margin:0 0 24px;">Acceso de empleados</h1>
          <div class="card panel"><form method="POST" action="/login">
            <div><label for="u">Usuario</label><input id="u" name="username" autocomplete="username"></div>
            <div><label for="p">Contraseña</label><input id="p" name="password" type="password" autocomplete="current-password"></div>
            <button class="btn btn-primary" style="align-self:flex-start;">Entrar</button></form>{extra}</div></div></div>""")

    def _comments(self):
        rows, _ = q("SELECT author, body FROM comments ORDER BY id DESC")
        items = "".join(f"<p><b>{r[0]}</b>: {r[1]}</p>" for r in (rows or [])) or "<p>Aún no hay novedades.</p>"
        self._page("Muro de equipo", f"""<form method="POST" action="/comments">
          <div><label for="a">Nombre</label><input id="a" name="author"></div>
          <div><label for="b">Comentario</label><textarea id="b" name="body" rows="3"></textarea></div>
          <button class="btn btn-primary" style="align-self:flex-start;">Publicar</button></form>
          <div class="result wall">{items}</div>""")

    def _export(self, data, method):
        if not data:
            self._page("Exportar reportes", "<p>Envía el reporte serializado en el campo <code>data</code> (POST /export, base64).</p>")
            return
        try:
            obj = pickle.loads(base64.b64decode(data))
            flag = self._hit("/export", data[:120], ["deserial"], method=method)
            self._page("Exportar reportes", f"<div class='result'>{html.escape(str(obj))}</div>", flag=flag)
        except Exception as e:
            self._hit("/export", data[:120], ["deserial"], success=False, method=method)
            self._page("Exportar reportes", f"<div class='result err'>{e}</div>")

    def _admin(self):
        s = self._session()
        if not s or s[1] != "admin":
            if s:
                self._hit("/admin", s[2], ["session"], success=False)
            self._page("Acceso restringido", "<p>Necesitas el rol de administrador. <a href='/login'>Inicia sesión</a>.</p>", 403, crumb=False)
            return
        flag = self._hit("/admin", s[2], ["session"]) if s[2] not in _issued else ""
        msgs, _ = q("SELECT id, nombre, empresa, mensaje FROM messages ORDER BY id DESC")
        mrows = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in (msgs or [])) \
            or "<tr><td colspan=4>Sin mensajes.</td></tr>"
        logs = pentest.read_log(30)[::-1]
        lrows = "".join(f"<tr><td>{e['ts']}</td><td>{e['ip']}</td><td>{e['route']}</td><td>{','.join(e['tags'])}</td>"
                        f"<td>{e['payload']}</td><td>{e['ua']}</td></tr>" for e in logs) or "<tr><td colspan=6>Sin eventos.</td></tr>"
        body = (f'<h3 style="margin:0 0 12px;">Mensajes del sitio</h3><div class="result"><table class="t">'
                f'<tr><th>#</th><th>Nombre</th><th>Empresa</th><th>Mensaje</th></tr>{mrows}</table></div>'
                f'<h3 style="margin:28px 0 12px;">Auditoría</h3><div class="result"><table class="t">'
                f'<tr><th>Hora</th><th>IP</th><th>Ruta</th><th>Clases</th><th>Payload</th><th>User-Agent</th></tr>{lrows}</table></div>')
        self._page("Panel de administración", body, flag=flag)

    def _lab(self, reveal):
        seen = pentest.seen_tags()
        rows = ""
        for route, cls, title, desc in pentest.CATALOG:
            n = seen.get(cls, 0)
            st = '<span class="pill">detectada</span>' if n else '<span class="pill warn">pendiente</span>'
            fl = html.escape(pentest.FLAGS[cls]) if (n or reveal) else "—"
            rows += (f"<tr><td><a href='{route}'>{html.escape(title)}</a></td><td>{html.escape(desc)}</td>"
                     f"<td>{cls}</td><td>{n}</td><td>{st}</td><td><code>{fl}</code></td></tr>")
        extra = "".join(f"<tr><td colspan=2>{k}</td><td>{k}</td><td>{seen.get(k, 0)}</td><td></td><td><code>{v}</code></td></tr>"
                        for k, v in pentest.FLAGS.items() if k in ("bruteforce", "exposure", "logpoison") and (seen.get(k) or reveal))
        soc = "activo" if (pentest.SOC_WEBHOOK_URL or pentest.SOC_ALERT_URL) else "desactivado (define SOC_WEBHOOK_URL)"
        body = (f'<div class="result"><table class="t"><tr><th>Módulo</th><th>Vulnerabilidad</th><th>Clase</th><th>Eventos</th>'
                f'<th>Estado</th><th>Bandera</th></tr>{rows}{extra}</table></div>'
                f'<p class="lab-note">Log: <code>{html.escape(pentest.ATTACK_LOG)}</code> · Reenvío al SOC: {soc} · '
                f'<a href="/portal/lab?reveal=1">mostrar todas las banderas</a></p>')
        self._page("Panel del laboratorio", body)


if __name__ == "__main__":
    init_db()
    os.makedirs(LABFILES, exist_ok=True)
    with open(os.path.join(LABFILES, "notas.txt"), "w") as f:
        f.write("notas de ejemplo, nada sensible aqui")
    with open(os.path.join(LABFILES, "nomina_demo.txt"), "w") as f:
        f.write("Formato demo de nomina. Datos ficticios.\n")
    print(f"Talento Vivo (lab) en http://localhost:{PORT}  (Ctrl+C para detener)")
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
