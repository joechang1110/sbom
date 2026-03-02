"""
app.py – SBOM 漏洞掃描系統 (Flask + SQLite)
"""
import os
import uuid
import logging
from functools import wraps
from datetime import datetime

from flask import (
    Flask, render_template, request, redirect, url_for,
    flash, session, jsonify, send_file
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename
import io

import database as db
from database import (
    init_db, get_user_by_username, get_user_by_id,
    list_tasks, get_task, create_task, delete_task, update_task_status,
    get_cve_results, get_top20, get_by_component,
    get_setting, set_setting, list_users, create_user, delete_user
)
from scanner import start_scan_thread
import sbom_parser

# ── App setup ─────────────────────────────────────────────────────────────────
BASE_DIR     = os.path.dirname(__file__)
UPLOAD_DIR   = os.path.join(BASE_DIR, "uploads")
REPORTS_DIR  = os.path.join(BASE_DIR, "reports")
os.makedirs(UPLOAD_DIR,  exist_ok=True)
os.makedirs(REPORTS_DIR, exist_ok=True)

ALLOWED_EXTS = {".json", ".xml", ".spdx", ".cdx", ".txt", ".csv", ".rdf"}

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger(__name__)

app = Flask(__name__, template_folder="templates", static_folder="static")
app.secret_key = os.environ.get("SECRET_KEY", "sbom-dev-secret-change-me")

# ── Helpers ───────────────────────────────────────────────────────────────────

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            flash("請先登入", "warning")
            return redirect(url_for("login", next=request.path))
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        user = get_user_by_id(session["user_id"])
        if not user or user["role"] != "admin":
            flash("需要管理員權限", "danger")
            return redirect(url_for("dashboard"))
        return f(*args, **kwargs)
    return decorated


def current_user():
    uid = session.get("user_id")
    if uid:
        return get_user_by_id(uid)
    return None


def allowed_file(filename: str) -> bool:
    ext = os.path.splitext(filename.lower())[1]
    return ext in ALLOWED_EXTS


# ── Auth ──────────────────────────────────────────────────────────────────────

@app.route("/login", methods=["GET", "POST"])
def login():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = get_user_by_username(username)
        if user and check_password_hash(user["password"], password):
            session["user_id"]   = user["id"]
            session["username"]  = user["username"]
            session["role"]      = user["role"]
            flash(f"歡迎回來，{username}！", "success")
            next_page = request.args.get("next") or url_for("dashboard")
            return redirect(next_page)
        flash("帳號或密碼錯誤", "danger")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("已登出", "info")
    return redirect(url_for("login"))


# ── Dashboard ─────────────────────────────────────────────────────────────────

@app.route("/")
@login_required
def dashboard():
    is_admin  = session.get("role") == "admin"
    uid       = session["user_id"] if not is_admin else None
    tasks     = list_tasks(uid)
    all_cves  = []
    for t in tasks:
        all_cves.extend(get_cve_results(t["id"]))
    stats = {
        "total_tasks":    len(tasks),
        "running_tasks":  sum(1 for t in tasks if t["status"] == "running"),
        "done_tasks":     sum(1 for t in tasks if t["status"] == "done"),
        "total_cves":     len(all_cves),
        "critical":       sum(1 for c in all_cves if c["severity"] == "CRITICAL"),
        "high":           sum(1 for c in all_cves if c["severity"] == "HIGH"),
        "medium":         sum(1 for c in all_cves if c["severity"] == "MEDIUM"),
        "low":            sum(1 for c in all_cves if c["severity"] == "LOW"),
    }
    return render_template("dashboard.html",
                           tasks=tasks[:5], stats=stats,
                           user=current_user())


# ── Tasks ─────────────────────────────────────────────────────────────────────

@app.route("/tasks")
@login_required
def tasks():
    is_admin = session.get("role") == "admin"
    uid      = session["user_id"] if not is_admin else None
    all_tasks = list_tasks(uid)
    return render_template("tasks.html", tasks=all_tasks, user=current_user())


@app.route("/tasks/new", methods=["GET", "POST"])
@login_required
def task_new():
    if request.method == "POST":
        name     = request.form.get("name", "").strip()
        desc     = request.form.get("description", "").strip()
        tool     = request.form.get("tool", "nvd-api")
        sbom_f   = request.files.get("sbom_file")

        if not name:
            flash("請填寫任務名稱", "danger")
            return render_template("task_form.html", user=current_user())

        sbom_path = None
        sbom_fmt  = None
        if sbom_f and sbom_f.filename:
            if not allowed_file(sbom_f.filename):
                flash("不支援的檔案格式，請上傳 JSON/XML/SPDX/CDX", "danger")
                return render_template("task_form.html", user=current_user())
            fname      = secure_filename(f"{uuid.uuid4().hex}_{sbom_f.filename}")
            sbom_path  = os.path.join(UPLOAD_DIR, fname)
            sbom_f.save(sbom_path)
            sbom_fmt   = sbom_parser.detect_format(sbom_path)

        task_id = create_task(name, desc, session["user_id"],
                              sbom_path, sbom_fmt, tool)
        flash(f"任務「{name}」已建立", "success")
        return redirect(url_for("task_detail", task_id=task_id))

    return render_template("task_form.html", user=current_user())


@app.route("/tasks/<int:task_id>")
@login_required
def task_detail(task_id):
    task    = get_task(task_id)
    if not task:
        flash("任務不存在", "danger")
        return redirect(url_for("tasks"))
    top20   = get_top20(task_id)
    by_comp = get_by_component(task_id)
    all_cves = get_cve_results(task_id)
    stats = {
        "total":    len(all_cves),
        "critical": sum(1 for c in all_cves if c["severity"]=="CRITICAL"),
        "high":     sum(1 for c in all_cves if c["severity"]=="HIGH"),
        "medium":   sum(1 for c in all_cves if c["severity"]=="MEDIUM"),
        "low":      sum(1 for c in all_cves if c["severity"]=="LOW"),
    }
    return render_template("task_detail.html",
                           task=task, top20=top20,
                           by_comp=by_comp, stats=stats,
                           all_cves=all_cves,
                           user=current_user())


@app.route("/tasks/<int:task_id>/delete", methods=["POST"])
@login_required
def task_delete(task_id):
    task = get_task(task_id)
    if not task:
        flash("任務不存在", "danger")
        return redirect(url_for("tasks"))
    is_admin = session.get("role") == "admin"
    if not is_admin and task["user_id"] != session["user_id"]:
        flash("無權限刪除此任務", "danger")
        return redirect(url_for("tasks"))
    delete_task(task_id)
    flash("任務已刪除", "success")
    return redirect(url_for("tasks"))


@app.route("/tasks/<int:task_id>/scan", methods=["POST"])
@login_required
def task_scan(task_id):
    task = get_task(task_id)
    if not task:
        return jsonify({"error": "not found"}), 404
    if task["status"] == "running":
        return jsonify({"status": "already running"}), 200
    start_scan_thread(task_id)
    return jsonify({"status": "started"})


@app.route("/tasks/<int:task_id>/status")
@login_required
def task_status(task_id):
    task = get_task(task_id)
    if not task:
        return jsonify({"error": "not found"}), 404
    all_cves  = get_cve_results(task_id)
    return jsonify({
        "status":   task["status"],
        "cve_count": len(all_cves),
        "updated_at": task["updated_at"],
    })


# ── Export ────────────────────────────────────────────────────────────────────

@app.route("/tasks/<int:task_id>/export/<fmt>")
@login_required
def export_report(task_id, fmt):
    import report_gen
    task = get_task(task_id)
    if not task:
        flash("任務不存在", "danger")
        return redirect(url_for("tasks"))

    safe_name = secure_filename(task["name"])
    timestamp = datetime.now().strftime("%Y%m%d_%H%M")

    try:
        if fmt == "excel":
            data     = report_gen.generate_excel(task_id)
            fname    = f"SBOM_Report_{safe_name}_{timestamp}.xlsx"
            mimetype = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        elif fmt == "word":
            data     = report_gen.generate_word(task_id)
            fname    = f"SBOM_Report_{safe_name}_{timestamp}.docx"
            mimetype = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        elif fmt == "pdf":
            data     = report_gen.generate_pdf(task_id)
            fname    = f"SBOM_Report_{safe_name}_{timestamp}.pdf"
            mimetype = "application/pdf"
        else:
            flash("不支援的格式", "danger")
            return redirect(url_for("task_detail", task_id=task_id))
    except Exception as e:
        log.exception(f"Report generation failed: {e}")
        flash(f"報告生成失敗：{e}", "danger")
        return redirect(url_for("task_detail", task_id=task_id))

    return send_file(io.BytesIO(data), mimetype=mimetype,
                     as_attachment=True, download_name=fname)


# ── Settings ──────────────────────────────────────────────────────────────────

@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    if request.method == "POST":
        action = request.form.get("action")
        if action == "save_api_key":
            key = request.form.get("nvd_api_key", "").strip()
            set_setting("nvd_api_key", key)
            flash("NVD API Key 已儲存", "success")
        elif action == "save_title":
            title = request.form.get("app_title", "").strip()
            if title:
                set_setting("app_title", title)
                flash("系統標題已更新", "success")
        return redirect(url_for("settings"))

    nvd_key   = get_setting("nvd_api_key", "")
    app_title = get_setting("app_title", "SBOM 漏洞掃描系統")
    return render_template("settings.html",
                           nvd_key=nvd_key,
                           app_title=app_title,
                           user=current_user())


# ── User management (admin) ───────────────────────────────────────────────────

@app.route("/admin/users")
@admin_required
def admin_users():
    users = list_users()
    return render_template("admin_users.html", users=users, user=current_user())


@app.route("/admin/users/new", methods=["POST"])
@admin_required
def admin_user_new():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "").strip()
    role     = request.form.get("role", "user")
    if not username or not password:
        flash("帳號和密碼不能為空", "danger")
    else:
        try:
            create_user(username, password, role)
            flash(f"使用者 {username} 已建立", "success")
        except Exception as e:
            flash(f"建立失敗：{e}", "danger")
    return redirect(url_for("admin_users"))


@app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
@admin_required
def admin_user_delete(user_id):
    if user_id == session["user_id"]:
        flash("無法刪除自己的帳號", "danger")
    else:
        delete_user(user_id)
        flash("使用者已刪除", "success")
    return redirect(url_for("admin_users"))


# ── Tool check API ───────────────────────────────────────────────────────────

@app.route("/api/check-tool")
@login_required
def api_check_tool():
    import shutil, subprocess
    name = request.args.get("name", "")
    if not name or name not in ("cve-bin-tool", "syft", "grype"):
        return jsonify({"error": "invalid tool"}), 400
    path = shutil.which(name)
    if not path:
        return jsonify({"installed": False, "version": ""})
    try:
        flag = "--version" if name != "grype" else "version"
        out  = subprocess.check_output([name, flag], stderr=subprocess.STDOUT,
                                       timeout=5, text=True)
        ver  = out.strip().splitlines()[0][:60]
    except Exception:
        ver = "已安裝"
    return jsonify({"installed": True, "version": ver})


# ── Context processor ─────────────────────────────────────────────────────────

@app.context_processor
def inject_globals():
    return {
        "app_title":   get_setting("app_title", "SBOM 漏洞掃描系統"),
        "now":         datetime.now(),
        "get_setting": get_setting,   # expose to templates
        "session":     session,
    }


# ── Main ──────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5050, debug=True)
