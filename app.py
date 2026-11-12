#!/usr/bin/env python3
"""
Лабораторная работа 2 — учебное веб-приложение с намеренными уязвимостями.

ВНИМАНИЕ: приложение УЯЗВИМО СПЕЦИАЛЬНО, в учебных целях.
Запускать только локально. Не выкладывать в интернет и не использовать
реальные данные.

Реализовано на стандартных модулях Python (http.server + sqlite3),
внешние зависимости не нужны.

Уязвимости (OWASP Top 10):
  1. A03:2021 Injection — SQL-инъекция в форме входа (/login).
  2. A03:2021 Injection — отражённый XSS на странице приветствия (/hello).

Запуск:
    python app.py                 # http://127.0.0.1:8000
    python app.py --port 9000     # другой порт
"""

import argparse
import html
import http.server
import sqlite3
import urllib.parse

DB = ":memory:"
_conn = None


def init_db():
    """Создаёт БД в памяти с тестовыми пользователями."""
    global _conn
    _conn = sqlite3.connect(DB, check_same_thread=False)
    _conn.executescript(
        """
        CREATE TABLE users (
            id       INTEGER PRIMARY KEY,
            username TEXT,
            password TEXT,
            role     TEXT
        );
        INSERT INTO users (username, password, role) VALUES
            ('admin', 'S3cr3t_admin_pw', 'admin'),
            ('alice', 'qwerty',          'user'),
            ('bob',   'password123',     'user');
        """
    )
    _conn.commit()


PAGE = """<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><title>Lab2</title></head>
<body style="font-family:sans-serif;max-width:640px;margin:40px auto">
<h1>Учебное приложение (намеренно уязвимое)</h1>

<h2>1. Вход (уязвим к SQL-инъекции)</h2>
<form action="/login" method="get">
  Логин: <input name="username"><br><br>
  Пароль: <input name="password" type="text"><br><br>
  <button type="submit">Войти</button>
</form>

<h2>2. Приветствие (уязвимо к XSS)</h2>
<form action="/hello" method="get">
  Имя: <input name="name"><br><br>
  <button type="submit">Поздороваться</button>
</form>
{result}
</body></html>"""


class Handler(http.server.BaseHTTPRequestHandler):
    def _send(self, body, status=200):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        params = urllib.parse.parse_qs(parsed.query)

        if parsed.path == "/login":
            self._send(self.handle_login(params))
        elif parsed.path == "/hello":
            self._send(self.handle_hello(params))
        elif parsed.path in ("/", "/index.html"):
            self._send(PAGE.format(result=""))
        else:
            self._send("<h1>404</h1>", status=404)

    # ---------- УЯЗВИМОСТЬ 1: SQL-инъекция ----------
    def handle_login(self, params):
        username = params.get("username", [""])[0]
        password = params.get("password", [""])[0]

        # УЯЗВИМО: значения подставляются в запрос напрямую (конкатенация строк).
        # Ввод вида  ' OR '1'='1  ломает логику запроса.
        query = (
            "SELECT username, role FROM users "
            f"WHERE username = '{username}' AND password = '{password}'"
        )
        try:
            rows = _conn.execute(query).fetchall()
        except sqlite3.Error as e:
            return PAGE.format(result=f"<p>Ошибка запроса: {e}</p>")

        if rows:
            items = "".join(f"<li>{u} (роль: {r})</li>" for u, r in rows)
            msg = f"<p>Успешный вход. Найдено записей: {len(rows)}</p><ul>{items}</ul>"
        else:
            msg = "<p>Неверный логин или пароль.</p>"
        return PAGE.format(result=msg)

    # ---------- УЯЗВИМОСТЬ 2: отражённый XSS ----------
    def handle_hello(self, params):
        name = params.get("name", [""])[0]
        # УЯЗВИМО: ввод пользователя вставляется в HTML без экранирования.
        # Ввод вида  <script>alert(1)</script>  выполнится в браузере.
        return PAGE.format(result=f"<p>Привет, {name}!</p>")

    def log_message(self, *args):
        pass  # тихий лог


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()

    init_db()
    server = http.server.ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"Запущено: http://{args.host}:{args.port}  (Ctrl+C — остановить)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nОстановлено.")


# Переменная html импортируется для патча (экранирование), см. patch.diff
_ = html

if __name__ == "__main__":
    main()
