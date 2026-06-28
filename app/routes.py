import json
from functools import wraps

from flask import (
    Blueprint,
    abort,
    current_app,
    make_response,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash

from .data import AUDIT_LOGS, AUTH_USERS, MODULES, USERS, get_module
from .lab_engine import get_exercise, normalize_difficulty, reset_scenario_state, simulate_lab


bp = Blueprint("main", __name__)


@bp.before_app_request
def refresh_session_profile():
    """Upgrade older session cookies to the current role-aware profile."""
    user = session.get("user")
    if user is None:
        return
    account = AUTH_USERS.get(user.get("username", "").lower())
    if account is None:
        session.clear()
        return
    if user != account["profile"]:
        session["user"] = account["profile"].copy()


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user" not in session:
            if request.headers.get("HX-Request"):
                response = make_response("", 401)
                response.headers["HX-Redirect"] = url_for("main.login")
                return response
            return redirect(url_for("main.login", next=request.path))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = session.get("user")
        if user is None:
            if request.headers.get("HX-Request"):
                response = make_response("", 401)
                response.headers["HX-Redirect"] = url_for("main.login")
                return response
            return redirect(url_for("main.login", next=request.path))
        if user.get("role_key") != "admin":
            abort(403)
        return view(*args, **kwargs)

    return wrapped


def module_or_404(module_id):
    module = get_module(module_id)
    if module is None:
        abort(404)
    return module


def current_progress():
    return session.get("completed_modules", [])


def next_incomplete_module(completed):
    return next((module["id"] for module in MODULES if module["id"] not in completed), None)


def safe_next_url(value):
    return value if value and value.startswith("/") and not value.startswith("//") else None


def requested_difficulty(source=None):
    if source is None:
        source = request.args
    return normalize_difficulty(source.get("difficulty", "low"))


@bp.app_context_processor
def inject_globals():
    return {
        "all_modules": MODULES,
        "current_user": session.get("user"),
        "lab_mode": session.get("lab_mode", "vulnerable"),
        "completed_count": len(current_progress()),
        "completed_modules": current_progress(),
        "in_progress_module": session.get("in_progress_module"),
    }


@bp.get("/")
def landing():
    return render_template("landing.html", public_page=True)


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        if session.get("user"):
            return redirect(url_for("main.dashboard"))
        return render_template("login.html", public_page=True, next_url=safe_next_url(request.args.get("next")))

    username = request.form.get("username", "").strip().lower()
    password = request.form.get("password", "")
    account = AUTH_USERS.get(username)
    if account and check_password_hash(account["password_hash"], password):
        session.clear()
        session["user"] = account["profile"].copy()
        session["lab_mode"] = "vulnerable"
        session["lab_state"] = {}
        session["completed_modules"] = list(account["completed_modules"])
        session["in_progress_module"] = account["in_progress_module"]
        destination = safe_next_url(request.form.get("next")) or url_for("main.dashboard")
        if request.headers.get("HX-Request"):
            response = make_response("", 204)
            response.headers["HX-Redirect"] = destination
            return response
        return redirect(destination)

    error = "That username and password did not match the local lab account."
    if request.headers.get("HX-Request"):
        return render_template("partials/login_form.html", error=error, next_url=safe_next_url(request.form.get("next")))
    return render_template("login.html", public_page=True, error=error, next_url=safe_next_url(request.form.get("next"))), 401


@bp.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("main.landing"))


@bp.get("/dashboard")
@login_required
def dashboard():
    completed = current_progress()
    return render_template(
        "dashboard.html",
        modules=MODULES,
        completed=completed,
        progress=round(len(completed) / len(MODULES) * 100),
        in_progress=session.get("in_progress_module"),
        active_page="dashboard",
    )


@bp.get("/modules/<module_id>")
@login_required
def module_detail(module_id):
    module = module_or_404(module_id)
    completed = current_progress()
    if module["id"] not in completed:
        session["in_progress_module"] = module["id"]
    difficulty = requested_difficulty()
    return render_template(
        "module_detail.html",
        module=module,
        exercise=get_exercise(module["id"], difficulty),
        difficulty=difficulty,
        active_tab="overview",
        active_page="modules",
        module_status="Completed" if module["id"] in completed else "In progress",
        is_complete=module["id"] in completed,
    )


@bp.get("/modules/<module_id>/tab/<tab>")
@login_required
def module_tab(module_id, tab):
    module = module_or_404(module_id)
    allowed_tabs = {"overview", "practice", "payloads", "hints", "secure-code", "remediation", "solution"}
    if tab not in allowed_tabs:
        abort(404)
    difficulty = requested_difficulty()
    return render_template(
        "partials/module_tab_content.html",
        module=module,
        exercise=get_exercise(module["id"], difficulty),
        active_tab=tab,
        difficulty=difficulty,
    )


@bp.get("/modules/<module_id>/practice")
@login_required
def module_practice(module_id):
    module = module_or_404(module_id)
    difficulty = requested_difficulty()
    return render_template(
        "partials/practice_panel.html",
        module=module,
        exercise=get_exercise(module["id"], difficulty),
        difficulty=difficulty,
    )


@bp.post("/modules/<module_id>/practice")
@login_required
def submit_practice(module_id):
    module = module_or_404(module_id)
    value = request.form.get("lab_input", "").strip()
    difficulty = requested_difficulty(request.form)
    mode = session.get("lab_mode", "vulnerable")

    if not value:
        result = {
            "tone": "warning",
            "title": "Input required",
            "status": "400 Bad Request",
            "message": "Provide a value to run this local simulation.",
        }
    elif len(value) > 2000:
        result = {
            "tone": "warning",
            "title": "Input limit reached",
            "status": "413 Content Too Large",
            "message": "The local simulator accepts at most 2,000 characters per request.",
        }
    else:
        lab_state = session.get("lab_state", {})
        result = simulate_lab(module, value, difficulty, mode, lab_state)
        session["lab_state"] = lab_state
    return render_template("partials/practice_result.html", result=result)


@bp.post("/modules/<module_id>/practice/reset")
@login_required
def reset_practice(module_id):
    module = module_or_404(module_id)
    difficulty = requested_difficulty(request.form)
    session["lab_state"] = reset_scenario_state(session.get("lab_state", {}), module["id"], difficulty)
    return render_template(
        "partials/practice_panel.html",
        module=module,
        exercise=get_exercise(module["id"], difficulty),
        difficulty=difficulty,
    )


@bp.get("/modules/<module_id>/hint")
@login_required
def module_hint(module_id):
    module = module_or_404(module_id)
    difficulty = requested_difficulty()
    hints = get_exercise(module["id"], difficulty)["hints"]
    level = request.args.get("level", "1")
    try:
        index = max(0, min(int(level) - 1, len(hints) - 1))
    except ValueError:
        index = 0
    return render_template("partials/hint_revealed.html", hint=hints[index], level=index + 1)


@bp.post("/mode")
@login_required
def set_mode():
    mode = request.form.get("mode", "vulnerable")
    if mode not in {"vulnerable", "secure"}:
        abort(400)
    session["lab_mode"] = mode
    response = make_response(render_template("components/mode_toggle.html", mode=mode))
    response.headers["HX-Trigger"] = json.dumps(
        {
            "showToast": {"message": f"{mode.title()} mode enabled", "tone": "success" if mode == "secure" else "warning"},
            "modeChanged": {"mode": mode},
        }
    )
    return response


@bp.get("/admin")
@admin_required
def admin():
    return render_template(
        "admin.html",
        users=USERS,
        logs=AUDIT_LOGS,
        active_page="admin",
    )


@bp.get("/admin/users")
@admin_required
def admin_users():
    query = request.args.get("q", "").strip().lower()
    role = request.args.get("role", "all").lower()
    users = [
        user
        for user in USERS
        if (not query or query in user["name"].lower() or query in user["email"].lower())
        and (role == "all" or user["role"].lower() == role)
    ]
    return render_template("partials/user_table.html", users=users)


@bp.post("/admin/reset")
@admin_required
def reset_lab():
    session["completed_modules"] = []
    session["in_progress_module"] = "a01"
    session["lab_mode"] = "vulnerable"
    session["lab_state"] = {}
    response = make_response(render_template("partials/reset_status.html"))
    response.headers["HX-Trigger"] = json.dumps(
        {"showToast": {"message": "Lab database reset", "tone": "success"}, "labReset": {}}
    )
    return response


@bp.post("/modules/<module_id>/complete")
@login_required
def complete_module(module_id):
    module = module_or_404(module_id)
    module_id = module["id"]
    completed = current_progress()
    if module_id not in completed:
        completed.append(module_id)
        session["completed_modules"] = completed
    session["in_progress_module"] = next_incomplete_module(completed)
    response = make_response(
        render_template(
            "partials/module_progress.html",
            module=module,
            module_status="Completed",
            is_complete=True,
            oob_update=True,
        )
    )
    response.headers["HX-Trigger"] = json.dumps(
        {"showToast": {"message": f"{module['owasp_id']} marked complete", "tone": "success"}}
    )
    return response


@bp.get("/solutions/<module_id>")
@login_required
def solution(module_id):
    module = module_or_404(module_id)
    difficulty = requested_difficulty()
    return render_template(
        "solution.html",
        module=module,
        exercise=get_exercise(module["id"], difficulty),
        difficulty=difficulty,
        active_page="solutions",
    )


@bp.get("/lab/debug-demo")
@login_required
def debug_demo():
    return render_template("debug_error.html", active_page="modules"), 500


@bp.get("/lab/secure-error")
@login_required
def secure_error_demo():
    return render_template(
        "error.html",
        code=500,
        title="Request could not be completed",
        message="The incident was recorded with correlation ID LAB-7F3A. No internal details were returned.",
        icon="shield-check",
    ), 500


@bp.get("/forbidden-demo")
def forbidden_demo():
    abort(403)


@bp.get("/health")
def health():
    return {"status": "healthy", "service": "owasp-lab"}
