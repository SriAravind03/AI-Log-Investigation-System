"""AI Log Investigation System — loopback-only Flask entry point."""

import csv
import hmac
import io
import json
import logging
import os
import secrets
from pathlib import Path

from flask import (
    Flask,
    Response,
    abort,
    flash,
    redirect,
    render_template,
    request,
    session,
    stream_with_context,
    url_for,
)

from investigator.analysis import SEVERITIES, severity
from investigator.overview import overview
from investigator.parsing import EXTENSIONS, InvalidLog
from investigator.storage import (
    COLUMNS,
    PAGE_SIZE,
    SORTS,
    close_db,
    db,
    history,
    init_db,
    save_investigation,
    selection,
)

BASE = Path(__file__).resolve().parent
MAX_BYTES = 10 * 1024 * 1024


def filters():
    result = {
        key: request.args.get(key, "").strip()[:255]
        for key in (
            "q",
            "severity",
            "ip",
            "user",
            "filename",
            "detection",
            "sort",
            "outliers",
            "alerts",
        )
    }
    if result["sort"] not in SORTS:
        result["sort"] = "risk"
    return result


def current_case():
    case_id = request.args.get("case", type=int)
    if "case" in request.args:
        if not case_id or not 0 < case_id < 2**63:
            abort(404)
        row = db().execute("SELECT * FROM investigations WHERE id=?", (case_id,)).fetchone()
        if not row:
            abort(404)
        return row
    return db().execute("SELECT * FROM investigations ORDER BY id DESC LIMIT 1").fetchone()


def reports(query, values, as_json):
    fields = ("id", "case_id", *COLUMNS)
    rows = db().execute(f"SELECT {','.join(fields)} {query}", values)
    if as_json:
        yield "["
        for i, row in enumerate(rows):
            item = dict(row)
            item["reasons"] = json.loads(item["reasons"])
            yield ("," if i else "") + json.dumps(item, ensure_ascii=False)
        yield "]"
    else:
        buffer = io.StringIO(newline="")
        writer = csv.writer(buffer)
        yield "\ufeff"
        writer.writerow(fields)
        yield buffer.getvalue()
        for row in rows:
            buffer.seek(0)
            buffer.truncate()
            writer.writerow(csv_value(value) for value in row)
            yield buffer.getvalue()


def csv_value(value):
    if isinstance(value, str) and value.lstrip().startswith(
        ("=", "+", "-", "@", "＝", "＋", "－", "＠")
    ):
        return "'" + value
    return value


def create_app(config=None):
    app = Flask(__name__)
    app.config.update(
        DATABASE=os.environ.get("LOG_DB", str(BASE / "database.db")),
        SECRET_KEY=secrets.token_bytes(32),
        MAX_CONTENT_LENGTH=MAX_BYTES + 128 * 1024,
        MAX_FORM_PARTS=16,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_NAME="investigation_session",
        TRUSTED_HOSTS=["127.0.0.1", "localhost", "[::1]"],
    )
    app.config.update(config or {})
    app.teardown_appcontext(close_db)
    with app.app_context():
        init_db()
    app.jinja_env.globals.update(severity=severity, levels=SEVERITIES, extensions=EXTENSIONS)

    @app.before_request
    def protect_changes():
        if request.method == "POST":
            stored = session.get("csrf", "")
            supplied = request.form.get("csrf", "")
            if not stored or not hmac.compare_digest(stored.encode(), supplied.encode()):
                return home("This form expired. Reload and try again.", 400)
        session.setdefault("csrf", secrets.token_hex(24))

    @app.after_request
    def headers(response):
        response.headers.update(
            {
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
            }
        )
        return response

    def home(error=None, status=200):
        return render_template("index.html", cases=history(), error=error), status

    @app.errorhandler(413)
    def too_large(_error):
        return home("Choose up to 10 files totaling 10 MB or less.", 413)

    @app.errorhandler(404)
    def missing(_error):
        return home("This page or investigation is no longer available.", 404)

    def import_files(files, sample=False):
        try:
            case_id, created = save_investigation(files, sample)
        except InvalidLog as exc:
            return home(str(exc), 400)
        if not created and not sample:
            flash("These files were already imported. Opened the existing investigation.")
        return redirect(url_for("dashboard", case=case_id), code=303)

    @app.route("/", methods=["GET", "POST"])
    def index():
        if request.method == "GET":
            return home()
        files = []
        names = set()
        size = 0
        for upload in request.files.getlist("logfile"):
            name = (upload.filename or "").replace("\\", "/").rsplit("/", 1)[-1].strip()
            if not name or len(name) > 180 or not name.isprintable():
                return home("Choose a log file with a readable name up to 180 characters.", 400)
            if name.casefold() in names:
                return home("Each file in an investigation needs a distinct name.", 400)
            names.add(name.casefold())
            content = upload.read()
            size += len(content)
            if size > MAX_BYTES:
                abort(413)
            files.append((name, content))
        return import_files(files)

    @app.post("/sample")
    def sample():
        example = BASE / "examples" / "gateway.jsonl"
        return import_files([(example.name, example.read_bytes())], sample=True)

    @app.post("/investigations/<int:case_id>/delete")
    def delete(case_id):
        if case_id >= 2**63 or request.form.get("confirm") != str(case_id):
            abort(400)
        with db() as conn:
            if not conn.execute("DELETE FROM investigations WHERE id=?", (case_id,)).rowcount:
                abort(404)
        flash("Investigation deleted.")
        return redirect(url_for("index"), code=303)

    @app.get("/rules")
    def rules():
        return render_template("rules.html")

    @app.get("/dashboard")
    def dashboard():
        case = current_case()
        if not case:
            return redirect(url_for("index"))
        args = filters()
        query, values = selection(case["id"], args)
        total = db().execute(f"SELECT COUNT(*) {query}", values).fetchone()[0]
        pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
        page = max(1, min(pages, request.args.get("page", 1, type=int)))
        offset = (page - 1) * PAGE_SIZE
        rows = db().execute(f"SELECT * {query} LIMIT ? OFFSET ?", [*values, PAGE_SIZE, offset])
        events = [{**row, "reasons": json.loads(row["reasons"])} for row in rows]

        def link(endpoint="dashboard", **changes):
            params = {**args, "case": case["id"], **changes}
            return url_for(endpoint, **{k: v for k, v in params.items() if v})

        return render_template(
            "dashboard.html",
            case=case,
            stats=overview(case["id"]),
            args=args,
            total=total,
            page=page,
            pages=pages,
            offset=offset,
            events=events,
            link=link,
            filtered=any(v for k, v in args.items() if k != "sort"),
        )

    @app.get("/export")
    def export():
        case = current_case()
        if not case:
            abort(404)
        ext = request.args.get("format", "csv")
        if ext not in {"json", "csv"}:
            abort(400)
        query, values = selection(case["id"], filters())
        mime = "application/json" if ext == "json" else "text/csv"
        return Response(
            stream_with_context(reports(query, values, ext == "json")),
            mimetype=mime,
            headers={
                "Content-Disposition": f"attachment; filename=investigation-{case['id']}.{ext}"
            },
        )

    return app


if __name__ == "__main__":
    # URLs can contain search terms, account names and IPs.
    logging.getLogger("werkzeug").setLevel(logging.WARNING)
    print("Open http://127.0.0.1:5000 in your browser. Press Ctrl+C to stop.", flush=True)
    create_app().run(host="127.0.0.1", port=5000, debug=False)
