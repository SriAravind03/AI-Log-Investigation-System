"""AI Log Investigation System — loopback-only Flask entry point."""

import csv
import hmac
import http.client
import io
import json
import logging
import os
import re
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

from investigator.analysis import DEFAULTS, SEVERITIES, TECHNIQUES, severity
from investigator.insights import QUESTIONS, brief, draft, locations
from investigator.overview import overview
from investigator.parsing import EXTENSIONS, InvalidLog
from investigator.report import generate
from investigator.storage import (
    COLUMNS,
    LIMITS,
    PAGE_SIZE,
    PROJECTION,
    SORTS,
    STATES,
    audit,
    close_db,
    db,
    evidence,
    file_hash,
    history,
    init_db,
    policy,
    save_investigation,
    selection,
    set_policy,
    transaction,
    unpack,
)

BASE = Path(__file__).resolve().parent
MAX_BYTES = 10 * 1024 * 1024


def filters():
    result = {
        key: request.args.get(key, "").strip()[:255]
        for key in (
            "q",
            "start",
            "end",
            "source",
            "review",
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
    if any("\x00" in v for v in result.values()):
        abort(400)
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
    fields = ("id", "case_id", *COLUMNS, "review", "comment")
    rows = db().execute(f"SELECT id,case_id,{PROJECTION},review,comment {query}", values)
    if as_json:
        yield "["
        for i, row in enumerate(rows):
            item = unpack(row)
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
            writer.writerow(csv_value(row[field]) for field in fields)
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
    app.config.update(
        GEO_DB=os.getenv("LOGLENS_MMDB"),
        OLLAMA_MODEL=os.getenv("LOGLENS_OLLAMA_MODEL"),
        MAX_FORM_MEMORY_SIZE=1024 * 1024,
    )
    app.config.update(config or {})
    app.teardown_appcontext(close_db)
    with app.app_context():
        init_db()
    app.jinja_env.globals.update(
        severity=severity,
        levels=SEVERITIES,
        extensions=EXTENSIONS,
        states=STATES,
        techniques=TECHNIQUES,
        limits=LIMITS,
        defaults=DEFAULTS,
        questions=QUESTIONS,
    )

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
        with transaction() as conn:
            if not conn.execute("DELETE FROM investigations WHERE id=?", (case_id,)).rowcount:
                abort(404)
        flash("Investigation deleted.")
        return redirect(url_for("index"), code=303)

    @app.route("/rules", methods=["GET", "POST"])
    def rules():
        if request.method == "POST":
            try:
                set_policy(request.form)
            except (TypeError, ValueError):
                abort(400)
            flash("Saved for future imports. Existing case scores are unchanged.")
            return redirect(url_for("rules"), 303)
        return render_template(
            "rules.html",
            policy=policy(),
            changes=db()
            .execute("SELECT * FROM audit WHERE case_id IS NULL ORDER BY id DESC LIMIT 5")
            .fetchall(),
        )

    @app.post("/investigations/<int:case_id>/review")
    def review(case_id):
        state = request.form.get("state")
        notes = request.form.get("notes", "").strip()
        rev = request.form.get("revision", type=int)
        eid = request.form.get("event_id", type=int)
        if (
            state not in STATES
            or len(notes) > 2000
            or "\x00" in notes
            or not 0 < case_id < 2**63
            or rev is None
            or not 0 <= rev < 2**31
            or ("event_id" in request.form and (not eid or not 0 < eid < 2**63))
        ):
            abort(400)
        with transaction() as conn:
            if eid:
                updated = conn.execute(
                    """UPDATE logs SET review=?,comment=?,revision=revision+1
                     WHERE case_id=? AND id=? AND revision=?""",
                    (state, notes, case_id, eid, rev),
                )
            else:
                updated = conn.execute(
                    """UPDATE investigations SET status=?,notes=?,revision=revision+1
                    WHERE id=? AND revision=?""",
                    (state, notes, case_id, rev),
                )
            if not updated.rowcount:
                abort(
                    409,
                    description="This item changed or was removed. Reopen the investigation before editing.",
                )
            audit(
                case_id,
                f"Event #{eid}" if eid else "Case review",
                state + (" · " + notes if notes else ""),
            )
        flash("Review saved in the case history.")
        target = request.form.get("view")
        context = {}
        if target in ("explorer", "timeline", "alerts"):
            context = {k: v for k, v in filters().items() if v}
            context["page"] = request.args.get("page", 1, type=int)
        if target == "assistant" and request.args.get("topic") in QUESTIONS:
            context["topic"] = request.args["topic"]
        return redirect(
            url_for(
                "dashboard",
                case=case_id,
                view=target if target in VIEWS else "overview",
                event=eid,
                **context,
            ),
            303,
        )

    @app.post("/investigations/<int:case_id>/verify")
    def verify(case_id):
        f = request.files.get("evidence")
        if not f or case_id >= 2**63:
            abort(400)
        digest = file_hash(f.read())
        with transaction():
            saved = evidence(case_id)
            if not saved:
                abort(404)
            match = next(
                (row["filename"] for row in saved if hmac.compare_digest(row["sha256"], digest)),
                None,
            )
            msg = f"Exact match for {match}" if match else "No matching file in this investigation."
            audit(case_id, "File verification", msg)
        flash(msg)
        return redirect(url_for("dashboard", case=case_id, view="reports"), 303)

    VIEWS = ("overview", "explorer", "alerts", "timeline", "assistant", "reports", "locations")

    @app.get("/dashboard")
    def dashboard():
        case = current_case()
        if not case:
            return redirect(url_for("index"))
        cid = case["id"]
        view = request.args.get("view", "overview")
        if view not in VIEWS:
            abort(404)
        args = filters()
        if view == "timeline":
            args["sort"] = "earliest"
        if view == "alerts":
            args["alerts"] = "1"
        if (
            view == "overview"
            and any(args[k] for k in args if k != "sort")
            or (view == "overview" and ("page" in request.args or "sort" in request.args))
        ):
            view = "explorer"
        stats = overview(cid)
        query, values = selection(cid, args, ordered=False)
        total = db().execute(f"SELECT COUNT(*) {query}", values).fetchone()[0]
        query += f" ORDER BY {SORTS[args['sort']]}"
        pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
        page = max(1, min(pages, request.args.get("page", 1, type=int)))
        offset = (page - 1) * PAGE_SIZE
        if view == "overview":
            rows = db().execute(
                """SELECT * FROM logs WHERE case_id=? ORDER BY
             CASE WHEN review IN ('Resolved','False positive') THEN 1 ELSE 0 END, risk_score DESC,timestamp DESC,id DESC LIMIT 7""",
                (cid,),
            )
        else:
            rows = db().execute(f"SELECT * {query} LIMIT ? OFFSET ?", [*values, PAGE_SIZE, offset])
        events = [unpack(row) for row in rows]

        def link(endpoint="dashboard", **changes):
            params = {**args, "case": cid, **changes}
            if endpoint == "dashboard":
                params.setdefault("view", view)
                if params["view"] == "assistant":
                    params.setdefault("topic", request.args.get("topic"))
                if params["view"] == "overview":
                    params = {k: v for k, v in params.items() if k in ("case", "event")}
            return url_for(endpoint, **{k: v for k, v in params.items() if v})

        review_context = {}
        if view in ("explorer", "timeline", "alerts"):
            review_context = {k: v for k, v in args.items() if v}
            review_context["page"] = page
        elif view == "assistant":
            review_context["topic"] = request.args.get("topic")
        extra = {"review_url": url_for("review", case_id=cid, **review_context)}
        if "event" in request.args:
            eid = request.args.get("event", type=int)
            if not eid or not 0 < eid < 2**63:
                abort(404)
            event = (
                db().execute("SELECT * FROM logs WHERE id=? AND case_id=?", (eid, cid)).fetchone()
            )
            if not event:
                abort(404)
            ev = unpack(event)
            ids = sorted({i for r in ev["reasons"] for i in r.get("records", [])})
            extra["selected"] = ev
            extra["related"] = (
                db()
                .execute(
                    'SELECT id,timestamp,filename,record_no FROM logs WHERE case_id=? AND "position" IN ('
                    + ",".join("?" for _ in ids)
                    + ") ORDER BY timestamp,id",
                    [cid, *ids],
                )
                .fetchall()
                if ids
                else []
            )
        if view == "reports":
            extra.update(
                manifest=evidence(cid),
                actions=db()
                .execute("SELECT * FROM audit WHERE case_id=? ORDER BY id DESC LIMIT 100", (cid,))
                .fetchall(),
            )
        if view == "locations":
            points, warning = locations(stats["ips"], case["sample"], app.config["GEO_DB"])
            extra.update(points=points, warning=warning)
        if view == "assistant":
            topic = request.args.get("topic", "priority")
            if topic not in QUESTIONS:
                abort(400)
            answer, refs = brief(case, stats, topic)
            extra.update(topic=topic, answer=answer, refs=refs)
        return render_template(
            "dashboard.html",
            view=view,
            case=case,
            stats=stats,
            args=args,
            total=total,
            page=page,
            pages=pages,
            offset=offset,
            events=events,
            link=link,
            case_policy=json.loads(case["policy"]),
            filtered=any(
                v
                for k, v in args.items()
                if k != "sort" and not (view == "alerts" and k == "alerts")
            ),
            **extra,
        )

    @app.post("/draft")
    def local_draft():
        case = current_case()
        model = app.config.get("OLLAMA_MODEL")
        if not case or not model or not re.fullmatch(r"[\w./:-]{1,150}", model):
            abort(400)
        try:
            return {"text": draft(model, overview(case["id"]))}
        except (ValueError, OSError, http.client.HTTPException):
            return {
                "error": "Ollama could not generate a draft. The local evidence summary is still available."
            }, 503

    @app.get("/export")
    def export():
        case = current_case()
        if not case:
            abort(404)
        ext = request.args.get("format", "csv")
        if ext not in {"json", "csv", "pdf"}:
            abort(400)
        if ext == "pdf":
            with transaction():
                case = current_case()
                contents = generate(case, overview(case["id"]))
                audit(case["id"], "Report created", "PDF case report")
            mime = "application/pdf"
        else:
            query, values = selection(case["id"], filters())
            mime = "application/json" if ext == "json" else "text/csv"
            with transaction():
                audit(case["id"], "Export requested", ext.upper() + " event export")
            contents = stream_with_context(reports(query, values, ext == "json"))
        return Response(
            contents,
            mimetype=mime,
            headers={
                "Content-Disposition": f"attachment; filename=investigation-{case['id']}.{ext}"
            },
        )

    return app


if __name__ == "__main__":
    logging.getLogger("werkzeug").setLevel(logging.WARNING)
    port = int(os.getenv("LOGLENS_PORT", "5000"))
    print(f"Open http://127.0.0.1:{port} in your browser. Press Ctrl+C to stop.", flush=True)
    create_app().run(host="127.0.0.1", port=port, debug=False)
