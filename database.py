"""
database.py – SQLite schema & helpers (no ORM, plain sqlite3)
"""
import sqlite3
import os
from contextlib import contextmanager

DB_PATH = os.path.join(os.path.dirname(__file__), "instance", "sbom.db")


@contextmanager
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with get_db() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            username    TEXT    UNIQUE NOT NULL,
            password    TEXT    NOT NULL,
            role        TEXT    NOT NULL DEFAULT 'user',
            created_at  TEXT    NOT NULL DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS tasks (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            name        TEXT    NOT NULL,
            description TEXT,
            status      TEXT    NOT NULL DEFAULT 'pending',
            sbom_file   TEXT,
            sbom_format TEXT,
            tool        TEXT    DEFAULT 'nvd-api',
            user_id     INTEGER NOT NULL,
            created_at  TEXT    NOT NULL DEFAULT (datetime('now')),
            updated_at  TEXT    NOT NULL DEFAULT (datetime('now')),
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS cve_results (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            task_id         INTEGER NOT NULL,
            cve_id          TEXT    NOT NULL,
            component       TEXT    NOT NULL,
            component_ver   TEXT,
            cvss_score      REAL    DEFAULT 0.0,
            cvss_version    TEXT    DEFAULT 'CVSS:3.1',
            severity        TEXT,
            description     TEXT,
            published_date  TEXT,
            modified_date   TEXT,
            nvd_url         TEXT,
            remediation     TEXT,
            fix_version     TEXT,
            FOREIGN KEY (task_id) REFERENCES tasks(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS settings (
            key     TEXT PRIMARY KEY,
            value   TEXT NOT NULL DEFAULT '',
            updated TEXT NOT NULL DEFAULT (datetime('now'))
        );

        INSERT OR IGNORE INTO settings(key, value) VALUES
            ('nvd_api_key',  ''),
            ('app_title',    'SBOM 漏洞掃描系統');
        """)

        # Default admin account (password: admin1234)
        from werkzeug.security import generate_password_hash
        pw = generate_password_hash("admin1234")
        db.execute(
            "INSERT OR IGNORE INTO users(username,password,role) VALUES(?,?,?)",
            ("admin", pw, "admin")
        )


# ── User helpers ─────────────────────────────────────────────────────────────

def get_user_by_username(username: str):
    with get_db() as db:
        return db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()


def get_user_by_id(user_id: int):
    with get_db() as db:
        return db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()


def create_user(username: str, password: str, role: str = "user"):
    from werkzeug.security import generate_password_hash
    with get_db() as db:
        db.execute(
            "INSERT INTO users(username,password,role) VALUES(?,?,?)",
            (username, generate_password_hash(password), role)
        )


def list_users():
    with get_db() as db:
        return db.execute("SELECT id,username,role,created_at FROM users ORDER BY id").fetchall()


def delete_user(user_id: int):
    with get_db() as db:
        db.execute("DELETE FROM users WHERE id=?", (user_id,))


# ── Task helpers ──────────────────────────────────────────────────────────────

def create_task(name, description, user_id, sbom_file=None, sbom_format=None, tool="nvd-api"):
    with get_db() as db:
        cur = db.execute(
            """INSERT INTO tasks(name,description,user_id,sbom_file,sbom_format,tool)
               VALUES(?,?,?,?,?,?)""",
            (name, description, user_id, sbom_file, sbom_format, tool)
        )
        return cur.lastrowid


def list_tasks(user_id=None):
    with get_db() as db:
        if user_id:
            return db.execute(
                """SELECT t.*, u.username,
                   (SELECT COUNT(*) FROM cve_results WHERE task_id=t.id) AS cve_count
                   FROM tasks t JOIN users u ON t.user_id=u.id
                   WHERE t.user_id=? ORDER BY t.created_at DESC""",
                (user_id,)
            ).fetchall()
        return db.execute(
            """SELECT t.*, u.username,
               (SELECT COUNT(*) FROM cve_results WHERE task_id=t.id) AS cve_count
               FROM tasks t JOIN users u ON t.user_id=u.id
               ORDER BY t.created_at DESC"""
        ).fetchall()


def get_task(task_id: int):
    with get_db() as db:
        return db.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()


def update_task_status(task_id: int, status: str):
    with get_db() as db:
        db.execute(
            "UPDATE tasks SET status=?,updated_at=datetime('now') WHERE id=?",
            (status, task_id)
        )


def delete_task(task_id: int):
    with get_db() as db:
        db.execute("DELETE FROM cve_results WHERE task_id=?", (task_id,))
        db.execute("DELETE FROM tasks WHERE id=?", (task_id,))


# ── CVE helpers ───────────────────────────────────────────────────────────────

def insert_cve_results(task_id: int, results: list):
    """results: list of dicts with keys matching cve_results columns"""
    with get_db() as db:
        db.execute("DELETE FROM cve_results WHERE task_id=?", (task_id,))
        for r in results:
            db.execute(
                """INSERT INTO cve_results
                   (task_id,cve_id,component,component_ver,cvss_score,cvss_version,
                    severity,description,published_date,modified_date,nvd_url,
                    remediation,fix_version)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (task_id, r.get("cve_id",""), r.get("component",""),
                 r.get("component_ver",""), r.get("cvss_score",0.0),
                 r.get("cvss_version","CVSS:3.1"), r.get("severity","UNKNOWN"),
                 r.get("description",""), r.get("published_date",""),
                 r.get("modified_date",""), r.get("nvd_url",""),
                 r.get("remediation",""), r.get("fix_version",""))
            )


def get_cve_results(task_id: int):
    with get_db() as db:
        return db.execute(
            "SELECT * FROM cve_results WHERE task_id=? ORDER BY cvss_score DESC",
            (task_id,)
        ).fetchall()


def get_top20(task_id: int):
    with get_db() as db:
        return db.execute(
            """SELECT * FROM cve_results WHERE task_id=?
               ORDER BY cvss_score DESC LIMIT 20""",
            (task_id,)
        ).fetchall()


def get_by_component(task_id: int):
    """Return dict { component: [cve rows] }"""
    with get_db() as db:
        rows = db.execute(
            """SELECT * FROM cve_results WHERE task_id=?
               ORDER BY component, cvss_score DESC""",
            (task_id,)
        ).fetchall()
    groups = {}
    for r in rows:
        comp = r["component"]
        groups.setdefault(comp, []).append(r)
    return groups


# ── Settings helpers ──────────────────────────────────────────────────────────

def get_setting(key: str, default: str = "") -> str:
    with get_db() as db:
        row = db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return row["value"] if row else default


def set_setting(key: str, value: str):
    with get_db() as db:
        db.execute(
            "INSERT INTO settings(key,value,updated) VALUES(?,?,datetime('now')) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated=excluded.updated",
            (key, value)
        )
