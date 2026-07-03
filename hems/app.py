import os
import secrets
from datetime import datetime, timedelta
from functools import wraps

from flask import Flask, request, jsonify, g, render_template, redirect, url_for
from werkzeug.security import generate_password_hash, check_password_hash

from seed import get_db, init_db, DB_PATH

app = Flask(__name__)
SESSION_TTL_HOURS = 12

if not os.path.exists(DB_PATH):
    init_db(reset=True)


# ---------- helpers ----------

def get_user_by_token(token):
    if not token:
        return None
    conn = get_db()
    row = conn.execute(
        """SELECT u.* FROM sessions s
           JOIN users u ON u.id = s.user_id
           WHERE s.token = ? AND s.revoked = 0 AND s.expires_at > datetime('now')""",
        (token,),
    ).fetchone()
    conn.close()
    return row


def get_token_from_request():
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return auth.split(" ", 1)[1]
    return request.cookies.get("session_token")


def current_user():
    if "user" not in g:
        g.user = get_user_by_token(get_token_from_request())
    return g.user


def get_user_permissions(user_id):
    conn = get_db()
    rows = conn.execute(
        """SELECT DISTINCT p.code FROM user_roles ur
           JOIN role_permissions rp ON rp.role_id = ur.role_id
           JOIN permissions p ON p.id = rp.permission_id
           WHERE ur.user_id = ?""",
        (user_id,),
    ).fetchall()
    conn.close()
    return {r["code"] for r in rows}


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user:
            return jsonify({"error": "unauthorized"}), 401
        if not user["is_active"]:
            return jsonify({"error": "account disabled"}), 403
        return fn(*args, **kwargs)
    return wrapper


def require_permission(code):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = current_user()
            if not user:
                return jsonify({"error": "unauthorized"}), 401
            perms = get_user_permissions(user["id"])
            if code not in perms:
                return jsonify({"error": f"forbidden: missing permission '{code}'"}), 403
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def log_audit(user_id, action, target_type=None, target_id=None, details=None):
    conn = get_db()
    conn.execute(
        "INSERT INTO audit_log (user_id, action, target_type, target_id, details) VALUES (?,?,?,?,?)",
        (user_id, action, target_type, target_id, details),
    )
    conn.commit()
    conn.close()


# ---------- pages (server-rendered, no JS build step needed) ----------

@app.route("/")
def index():
    user = current_user()
    if not user:
        return redirect(url_for("login_page"))
    return redirect(url_for("dashboard_page"))


@app.route("/login")
def login_page():
    return render_template("login.html")


@app.route("/dashboard")
def dashboard_page():
    user = current_user()
    if not user:
        return redirect(url_for("login_page"))
    perms = sorted(get_user_permissions(user["id"]))
    conn = get_db()
    roles = [r["name"] for r in conn.execute(
        """SELECT r.name FROM roles r JOIN user_roles ur ON ur.role_id = r.id
           WHERE ur.user_id = ?""", (user["id"],)
    ).fetchall()]
    company = conn.execute("SELECT * FROM company_settings WHERE id = 1").fetchone()
    conn.close()
    return render_template("dashboard.html", user=user, roles=roles, perms=perms, company=company)


@app.route("/admin/users")
def admin_users_page():
    user = current_user()
    if not user:
        return redirect(url_for("login_page"))
    if "admin.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    users = conn.execute(
        """SELECT u.*, b.name as branch_name FROM users u
           LEFT JOIN branches b ON b.id = u.branch_id ORDER BY u.id"""
    ).fetchall()
    roles = conn.execute("SELECT * FROM roles ORDER BY name").fetchall()
    branches = conn.execute("SELECT * FROM branches ORDER BY name").fetchall()
    user_roles = {}
    for r in conn.execute("SELECT user_id, role_id FROM user_roles"):
        user_roles.setdefault(r["user_id"], set()).add(r["role_id"])
    conn.close()
    return render_template(
        "users.html", users=users, roles=roles, branches=branches, user_roles=user_roles
    )


@app.route("/admin/company")
def admin_company_page():
    user = current_user()
    if not user:
        return redirect(url_for("login_page"))
    if "admin.edit" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    company = conn.execute("SELECT * FROM company_settings WHERE id = 1").fetchone()
    conn.close()
    return render_template("company.html", company=company)


# ---------- auth API ----------

@app.route("/api/login", methods=["POST"])
def api_login():
    data = request.get_json(force=True, silent=True) or request.form
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE lower(email) = ?", (email,)).fetchone()

    success = bool(user and user["is_active"] and check_password_hash(user["password_hash"], password))

    conn.execute(
        "INSERT INTO login_activity (user_id, email_attempted, success, ip_address, user_agent) VALUES (?,?,?,?,?)",
        (user["id"] if user else None, email, int(success), request.remote_addr, request.headers.get("User-Agent")),
    )
    conn.commit()

    if not success:
        conn.close()
        return jsonify({"error": "invalid credentials or inactive account"}), 401

    token = secrets.token_urlsafe(32)
    expires_at = (datetime.utcnow() + timedelta(hours=SESSION_TTL_HOURS)).strftime("%Y-%m-%d %H:%M:%S")
    conn.execute(
        "INSERT INTO sessions (token, user_id, expires_at, ip_address, user_agent) VALUES (?,?,?,?,?)",
        (token, user["id"], expires_at, request.remote_addr, request.headers.get("User-Agent")),
    )
    conn.commit()
    conn.close()

    resp = jsonify({"token": token, "expires_at": expires_at, "user": {"id": user["id"], "name": user["full_name"]}})
    resp.set_cookie("session_token", token, httponly=True, samesite="Lax", max_age=SESSION_TTL_HOURS * 3600)
    return resp


@app.route("/api/logout", methods=["POST"])
@login_required
def api_logout():
    token = get_token_from_request()
    conn = get_db()
    conn.execute("UPDATE sessions SET revoked = 1 WHERE token = ?", (token,))
    conn.commit()
    conn.close()
    resp = jsonify({"ok": True})
    resp.delete_cookie("session_token")
    return resp


@app.route("/api/me")
@login_required
def api_me():
    user = current_user()
    perms = sorted(get_user_permissions(user["id"]))
    return jsonify({"id": user["id"], "name": user["full_name"], "email": user["email"], "permissions": perms})


# ---------- user management API (RBAC enforced) ----------

@app.route("/api/users", methods=["POST"])
@require_permission("admin.create")
def api_create_user():
    data = request.get_json(force=True)
    required = ["full_name", "email", "password"]
    missing = [f for f in required if not data.get(f)]
    if missing:
        return jsonify({"error": f"missing fields: {missing}"}), 400

    conn = get_db()
    if conn.execute("SELECT id FROM users WHERE lower(email)=?", (data["email"].lower(),)).fetchone():
        conn.close()
        return jsonify({"error": "email already exists"}), 409

    cur = conn.execute(
        "INSERT INTO users (full_name, email, password_hash, branch_id, department_id) VALUES (?,?,?,?,?)",
        (data["full_name"], data["email"], generate_password_hash(data["password"]),
         data.get("branch_id"), data.get("department_id")),
    )
    user_id = cur.lastrowid
    for role_id in data.get("role_ids", []):
        conn.execute("INSERT OR IGNORE INTO user_roles (user_id, role_id) VALUES (?,?)", (user_id, role_id))
    conn.commit()
    conn.close()
    log_audit(current_user()["id"], "create_user", "user", user_id)
    return jsonify({"id": user_id}), 201


@app.route("/api/users/<int:user_id>", methods=["PUT"])
@require_permission("admin.edit")
def api_update_user(user_id):
    data = request.get_json(force=True)
    conn = get_db()
    if not conn.execute("SELECT id FROM users WHERE id = ?", (user_id,)).fetchone():
        conn.close()
        return jsonify({"error": "user not found"}), 404

    # Build dynamic update — only touch fields that were sent
    allowed = ["full_name", "branch_id", "department_id", "is_active"]
    sets = []
    values = []
    for f in allowed:
        if f in data:
            sets.append(f"{f} = ?")
            values.append(data[f])

    # Email: check uniqueness before updating
    if "email" in data:
        existing = conn.execute(
            "SELECT id FROM users WHERE lower(email) = ? AND id != ?",
            (data["email"].lower(), user_id)
        ).fetchone()
        if existing:
            conn.close()
            return jsonify({"error": "email already in use by another user"}), 409
        sets.append("email = ?")
        values.append(data["email"])

    # Optional password change
    if data.get("password"):
        from werkzeug.security import generate_password_hash
        sets.append("password_hash = ?")
        values.append(generate_password_hash(data["password"]))

    if sets:
        conn.execute(f"UPDATE users SET {', '.join(sets)} WHERE id = ?", values + [user_id])
        conn.commit()

    conn.close()
    log_audit(current_user()["id"], "update_user", "user", user_id)
    return jsonify({"ok": True})



@require_permission("admin.edit")
def api_set_user_roles(user_id):
    data = request.get_json(force=True)
    role_ids = data.get("role_ids", [])
    conn = get_db()
    conn.execute("DELETE FROM user_roles WHERE user_id = ?", (user_id,))
    for rid in role_ids:
        conn.execute("INSERT INTO user_roles (user_id, role_id) VALUES (?,?)", (user_id, rid))
    conn.commit()
    conn.close()
    log_audit(current_user()["id"], "set_roles", "user", user_id, details=str(role_ids))
    return jsonify({"ok": True})


@app.route("/api/users/<int:user_id>/status", methods=["PUT"])
@require_permission("admin.edit")
def api_toggle_user(user_id):
    data = request.get_json(force=True)
    is_active = 1 if data.get("is_active") else 0
    conn = get_db()
    conn.execute("UPDATE users SET is_active = ? WHERE id = ?", (is_active, user_id))
    conn.commit()
    conn.close()
    log_audit(current_user()["id"], "toggle_active", "user", user_id, details=str(is_active))
    return jsonify({"ok": True})


# ---------- company settings API ----------

@app.route("/api/company", methods=["PUT"])
@require_permission("admin.edit")
def api_update_company():
    data = request.get_json(force=True)
    fields = ["company_name", "registration_number", "tax_number", "address",
              "report_header", "report_footer", "primary_email", "primary_contact",
              "smtp_host", "smtp_port", "smtp_user", "smtp_pass", "smtp_from"]
    sets = ", ".join(f"{f} = ?" for f in fields if f in data)
    values = [data[f] for f in fields if f in data]
    if not sets:
        return jsonify({"error": "no fields to update"}), 400
    conn = get_db()
    conn.execute(f"UPDATE company_settings SET {sets}, updated_at = datetime('now') WHERE id = 1", values)
    conn.commit()
    conn.close()
    log_audit(current_user()["id"], "update_company_settings", "company_settings", 1)
    return jsonify({"ok": True})


# ---------- roles/permissions lookup (for building dynamic checkboxes in UI) ----------

@app.route("/api/roles")
@login_required
def api_roles():
    conn = get_db()
    roles = [dict(r) for r in conn.execute("SELECT * FROM roles ORDER BY name")]
    conn.close()
    return jsonify(roles)


@app.route("/api/permissions")
@login_required
def api_permissions():
    conn = get_db()
    perms = [dict(r) for r in conn.execute("SELECT * FROM permissions ORDER BY module, code")]
    conn.close()
    return jsonify(perms)


# ---------- Branches management ----------

@app.route("/admin/branches")
def admin_branches_page():
    user = current_user()
    if not user:
        return redirect(url_for("login_page"))
    if "admin.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    branches = conn.execute("SELECT * FROM branches ORDER BY name").fetchall()
    conn.close()
    return render_template("branches.html", branches=branches)


@app.route("/api/branches", methods=["POST"])
@require_permission("admin.create")
def api_create_branch():
    data = request.get_json(force=True)
    if not data.get("name"):
        return jsonify({"error": "name is required"}), 400
    conn = get_db()
    if conn.execute("SELECT id FROM branches WHERE lower(name)=?", (data["name"].lower(),)).fetchone():
        conn.close()
        return jsonify({"error": "branch name already exists"}), 409
    cur = conn.execute(
        "INSERT INTO branches (name, location) VALUES (?,?)",
        (data["name"], data.get("location"))
    )
    conn.commit()
    bid = cur.lastrowid
    conn.close()
    log_audit(current_user()["id"], "create_branch", "branch", bid)
    return jsonify({"id": bid}), 201


@app.route("/api/branches/<int:branch_id>", methods=["PUT"])
@require_permission("admin.edit")
def api_update_branch(branch_id):
    data = request.get_json(force=True)
    conn = get_db()
    if not conn.execute("SELECT id FROM branches WHERE id=?", (branch_id,)).fetchone():
        conn.close()
        return jsonify({"error": "branch not found"}), 404
    fields, values = [], []
    for f in ["name", "location", "is_active"]:
        if f in data:
            fields.append(f"{f} = ?")
            values.append(data[f])
    if fields:
        conn.execute(f"UPDATE branches SET {', '.join(fields)} WHERE id=?", values + [branch_id])
        conn.commit()
    conn.close()
    log_audit(current_user()["id"], "update_branch", "branch", branch_id)
    return jsonify({"ok": True})


@app.route("/api/branches/<int:branch_id>", methods=["DELETE"])
@require_permission("admin.delete")
def api_delete_branch(branch_id):
    conn = get_db()
    if not conn.execute("SELECT id FROM branches WHERE id=?", (branch_id,)).fetchone():
        conn.close()
        return jsonify({"error": "branch not found"}), 404
    # Protect: don't allow deleting a branch that has users assigned to it
    users_in_branch = conn.execute("SELECT COUNT(*) AS c FROM users WHERE branch_id=?", (branch_id,)).fetchone()["c"]
    if users_in_branch > 0:
        conn.close()
        return jsonify({"error": f"Cannot delete: {users_in_branch} user(s) assigned to this branch. Reassign them first."}), 409
    conn.execute("DELETE FROM branches WHERE id=?", (branch_id,))
    conn.commit()
    conn.close()
    log_audit(current_user()["id"], "delete_branch", "branch", branch_id)
    return jsonify({"ok": True})



# Permissions used: fleet.view / fleet.create / fleet.edit / fleet.delete

def vehicle_profitability(conn, vehicle_id):
    """Revenue generated minus maintenance cost minus other expenses, for one vehicle."""
    revenue = conn.execute(
        "SELECT COALESCE(SUM(revenue_generated),0) AS v FROM vehicle_activities WHERE vehicle_id = ?",
        (vehicle_id,),
    ).fetchone()["v"]
    maintenance_cost = conn.execute(
        "SELECT COALESCE(SUM(cost),0) AS v FROM maintenance_records WHERE vehicle_id = ?",
        (vehicle_id,),
    ).fetchone()["v"]
    other_expenses = conn.execute(
        "SELECT COALESCE(SUM(amount),0) AS v FROM vehicle_expenses WHERE vehicle_id = ?",
        (vehicle_id,),
    ).fetchone()["v"]
    return {
        "revenue": revenue,
        "maintenance_cost": maintenance_cost,
        "other_expenses": other_expenses,
        "total_cost": maintenance_cost + other_expenses,
        "net": revenue - maintenance_cost - other_expenses,
    }


@app.route("/fleet")
def fleet_page():
    user = current_user()
    if not user:
        return redirect(url_for("login_page"))
    if "fleet.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    vehicles = conn.execute(
        """SELECT v.*, d.full_name AS driver_name, b.name AS branch_name
           FROM vehicles v
           LEFT JOIN drivers d ON d.id = v.assigned_driver_id
           LEFT JOIN branches b ON b.id = v.branch_id
           ORDER BY v.asset_code"""
    ).fetchall()
    profitability = {v["id"]: vehicle_profitability(conn, v["id"]) for v in vehicles}
    drivers = conn.execute("SELECT * FROM drivers WHERE is_active = 1 ORDER BY full_name").fetchall()
    branches = conn.execute("SELECT * FROM branches ORDER BY name").fetchall()
    can_edit = "fleet.edit" in get_user_permissions(user["id"])
    can_create = "fleet.create" in get_user_permissions(user["id"])
    conn.close()
    return render_template(
        "fleet.html", vehicles=vehicles, profitability=profitability,
        drivers=drivers, branches=branches, can_edit=can_edit, can_create=can_create,
    )


@app.route("/fleet/<int:vehicle_id>")
def fleet_detail_page(vehicle_id):
    user = current_user()
    if not user:
        return redirect(url_for("login_page"))
    if "fleet.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    vehicle = conn.execute(
        """SELECT v.*, d.full_name AS driver_name FROM vehicles v
           LEFT JOIN drivers d ON d.id = v.assigned_driver_id WHERE v.id = ?""",
        (vehicle_id,),
    ).fetchone()
    if not vehicle:
        conn.close()
        return "Vehicle not found", 404
    activities = conn.execute(
        """SELECT a.*, d.full_name AS driver_name FROM vehicle_activities a
           LEFT JOIN drivers d ON d.id = a.driver_id
           WHERE a.vehicle_id = ? ORDER BY a.activity_date DESC""",
        (vehicle_id,),
    ).fetchall()
    maintenance = conn.execute(
        "SELECT * FROM maintenance_records WHERE vehicle_id = ? ORDER BY service_date DESC",
        (vehicle_id,),
    ).fetchall()
    expenses = conn.execute(
        "SELECT * FROM vehicle_expenses WHERE vehicle_id = ? ORDER BY expense_date DESC",
        (vehicle_id,),
    ).fetchall()
    evaluations = conn.execute(
        """SELECT e.*, d.full_name AS driver_name FROM driver_evaluations e
           LEFT JOIN drivers d ON d.id = e.driver_id
           WHERE e.vehicle_id = ? ORDER BY e.evaluation_date DESC""",
        (vehicle_id,),
    ).fetchall()
    drivers = conn.execute("SELECT * FROM drivers WHERE is_active = 1 ORDER BY full_name").fetchall()
    profit = vehicle_profitability(conn, vehicle_id)
    can_edit = "fleet.edit" in get_user_permissions(user["id"])
    conn.close()
    return render_template(
        "fleet_detail.html", vehicle=vehicle, activities=activities, maintenance=maintenance,
        expenses=expenses, evaluations=evaluations, drivers=drivers, profit=profit, can_edit=can_edit,
    )


@app.route("/api/fleet/vehicles", methods=["POST"])
@require_permission("fleet.create")
def api_create_vehicle():
    data = request.get_json(force=True)
    if not data.get("asset_code") or not data.get("type"):
        return jsonify({"error": "asset_code and type are required"}), 400
    conn = get_db()
    if conn.execute("SELECT id FROM vehicles WHERE asset_code = ?", (data["asset_code"],)).fetchone():
        conn.close()
        return jsonify({"error": "asset_code already exists"}), 409
    cur = conn.execute(
        """INSERT INTO vehicles (asset_code, plate_number, type, make, model, year,
           branch_id, assigned_driver_id, odometer_km, purchase_cost, purchase_date)
           VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
        (data["asset_code"], data.get("plate_number"), data["type"], data.get("make"),
         data.get("model"), data.get("year"), data.get("branch_id"), data.get("assigned_driver_id"),
         data.get("odometer_km", 0), data.get("purchase_cost"), data.get("purchase_date")),
    )
    conn.commit()
    vid = cur.lastrowid
    conn.close()
    log_audit(current_user()["id"], "create_vehicle", "vehicle", vid)
    return jsonify({"id": vid}), 201


@app.route("/api/fleet/vehicles/<int:vehicle_id>", methods=["PUT"])
@require_permission("fleet.edit")
def api_update_vehicle(vehicle_id):
    data = request.get_json(force=True)
    fields = ["plate_number", "type", "make", "model", "year", "branch_id",
              "assigned_driver_id", "status", "odometer_km"]
    sets = ", ".join(f"{f} = ?" for f in fields if f in data)
    values = [data[f] for f in fields if f in data]
    if not sets:
        return jsonify({"error": "no fields to update"}), 400
    conn = get_db()
    if not conn.execute("SELECT id FROM vehicles WHERE id = ?", (vehicle_id,)).fetchone():
        conn.close()
        return jsonify({"error": "vehicle not found"}), 404
    conn.execute(f"UPDATE vehicles SET {sets} WHERE id = ?", values + [vehicle_id])
    conn.commit()
    conn.close()
    log_audit(current_user()["id"], "update_vehicle", "vehicle", vehicle_id)
    return jsonify({"ok": True})


@app.route("/api/fleet/vehicles/<int:vehicle_id>/activities", methods=["POST"])
@require_permission("fleet.create")
def api_log_activity(vehicle_id):
    data = request.get_json(force=True)
    if not data.get("activity_date") or not data.get("activity_type"):
        return jsonify({"error": "activity_date and activity_type are required"}), 400
    conn = get_db()
    if not conn.execute("SELECT id FROM vehicles WHERE id = ?", (vehicle_id,)).fetchone():
        conn.close()
        return jsonify({"error": "vehicle not found"}), 404

    start_od = data.get("start_odometer")
    end_od = data.get("end_odometer")
    distance = data.get("distance_km")
    if distance is None and start_od is not None and end_od is not None:
        if end_od < start_od:
            conn.close()
            return jsonify({"error": "end_odometer cannot be less than start_odometer"}), 400
        distance = end_od - start_od

    cur = conn.execute(
        """INSERT INTO vehicle_activities (vehicle_id, driver_id, activity_date, activity_type,
           description, start_odometer, end_odometer, distance_km, hours_used, revenue_generated, created_by)
           VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
        (vehicle_id, data.get("driver_id"), data["activity_date"], data["activity_type"],
         data.get("description"), start_od, end_od, distance, data.get("hours_used"),
         data.get("revenue_generated", 0), current_user()["id"]),
    )
    # keep vehicle odometer current if a higher reading was logged
    if end_od is not None:
        conn.execute(
            "UPDATE vehicles SET odometer_km = MAX(odometer_km, ?) WHERE id = ?",
            (end_od, vehicle_id),
        )
    conn.commit()
    aid = cur.lastrowid
    conn.close()
    log_audit(current_user()["id"], "log_activity", "vehicle", vehicle_id)
    return jsonify({"id": aid}), 201


@app.route("/api/fleet/vehicles/<int:vehicle_id>/maintenance", methods=["POST"])
@require_permission("fleet.create")
def api_log_maintenance(vehicle_id):
    data = request.get_json(force=True)
    required = ["maintenance_type", "description", "service_date"]
    missing = [f for f in required if not data.get(f)]
    if missing:
        return jsonify({"error": f"missing fields: {missing}"}), 400
    conn = get_db()
    if not conn.execute("SELECT id FROM vehicles WHERE id = ?", (vehicle_id,)).fetchone():
        conn.close()
        return jsonify({"error": "vehicle not found"}), 404
    cur = conn.execute(
        """INSERT INTO maintenance_records (vehicle_id, maintenance_type, description, service_date,
           odometer_km, cost, vendor, next_due_date, next_due_odometer, status, created_by)
           VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
        (vehicle_id, data["maintenance_type"], data["description"], data["service_date"],
         data.get("odometer_km"), data.get("cost", 0), data.get("vendor"),
         data.get("next_due_date"), data.get("next_due_odometer"),
         data.get("status", "completed"), current_user()["id"]),
    )
    conn.commit()
    mid = cur.lastrowid
    conn.close()
    log_audit(current_user()["id"], "log_maintenance", "vehicle", vehicle_id)
    return jsonify({"id": mid}), 201


@app.route("/api/fleet/vehicles/<int:vehicle_id>/expenses", methods=["POST"])
@require_permission("fleet.create")
def api_log_expense(vehicle_id):
    data = request.get_json(force=True)
    required = ["expense_type", "amount", "expense_date"]
    missing = [f for f in required if not data.get(f)]
    if missing:
        return jsonify({"error": f"missing fields: {missing}"}), 400
    try:
        amount = float(data["amount"])
    except (TypeError, ValueError):
        return jsonify({"error": "amount must be a number"}), 400
    if amount < 0:
        return jsonify({"error": "amount cannot be negative"}), 400
    conn = get_db()
    if not conn.execute("SELECT id FROM vehicles WHERE id = ?", (vehicle_id,)).fetchone():
        conn.close()
        return jsonify({"error": "vehicle not found"}), 404
    cur = conn.execute(
        """INSERT INTO vehicle_expenses (vehicle_id, expense_type, amount, expense_date, notes, created_by)
           VALUES (?,?,?,?,?,?)""",
        (vehicle_id, data["expense_type"], amount, data["expense_date"],
         data.get("notes"), current_user()["id"]),
    )
    conn.commit()
    eid = cur.lastrowid
    conn.close()
    log_audit(current_user()["id"], "log_expense", "vehicle", vehicle_id)
    return jsonify({"id": eid}), 201


@app.route("/api/fleet/vehicles/<int:vehicle_id>/evaluations", methods=["POST"])
@require_permission("fleet.create")
def api_log_evaluation(vehicle_id):
    data = request.get_json(force=True)
    if not data.get("driver_id") or not data.get("evaluation_date"):
        return jsonify({"error": "driver_id and evaluation_date are required"}), 400
    for score_field in ["safety_score", "punctuality_score", "vehicle_care_score"]:
        v = data.get(score_field)
        if v is not None and not (1 <= int(v) <= 10):
            return jsonify({"error": f"{score_field} must be between 1 and 10"}), 400
    conn = get_db()
    if not conn.execute("SELECT id FROM drivers WHERE id = ?", (data["driver_id"],)).fetchone():
        conn.close()
        return jsonify({"error": "driver not found"}), 404
    cur = conn.execute(
        """INSERT INTO driver_evaluations (driver_id, vehicle_id, evaluation_date, safety_score,
           punctuality_score, vehicle_care_score, incident_reported, incident_notes, notes, evaluated_by)
           VALUES (?,?,?,?,?,?,?,?,?,?)""",
        (data["driver_id"], vehicle_id, data["evaluation_date"], data.get("safety_score"),
         data.get("punctuality_score"), data.get("vehicle_care_score"),
         int(bool(data.get("incident_reported", False))), data.get("incident_notes"),
         data.get("notes"), current_user()["id"]),
    )
    conn.commit()
    evid = cur.lastrowid
    conn.close()
    log_audit(current_user()["id"], "log_evaluation", "driver", data["driver_id"])
    return jsonify({"id": evid}), 201


@app.route("/api/fleet/vehicles/<int:vehicle_id>/profitability")
@require_permission("fleet.view")
def api_vehicle_profitability(vehicle_id):
    conn = get_db()
    if not conn.execute("SELECT id FROM vehicles WHERE id = ?", (vehicle_id,)).fetchone():
        conn.close()
        return jsonify({"error": "vehicle not found"}), 404
    result = vehicle_profitability(conn, vehicle_id)
    conn.close()
    return jsonify(result)


@app.route("/api/fleet/drivers", methods=["POST"])
@require_permission("fleet.create")
def api_create_driver():
    data = request.get_json(force=True)
    if not data.get("full_name"):
        return jsonify({"error": "full_name is required"}), 400
    conn = get_db()
    cur = conn.execute(
        "INSERT INTO drivers (full_name, license_number, phone, branch_id) VALUES (?,?,?,?)",
        (data["full_name"], data.get("license_number"), data.get("phone"), data.get("branch_id")),
    )
    conn.commit()
    did = cur.lastrowid
    conn.close()
    return jsonify({"id": did}), 201


# ---------- Forgot password flow ----------
# Step 1: show request form  /forgot-password
# Step 2: POST email → generate 6-digit code, send email, redirect to verify page
# Step 3: show verify form   /verify-code?email=...
# Step 4: POST code + new password → validate code, change password

import smtplib, random, string
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart


def _send_reset_email(to_email, code, user_name):
    """
    Send reset code via SMTP using company_settings configuration.
    Console fallback when SMTP host is not configured — code prints to terminal.
    Gmail setup: smtp.gmail.com, port 587, use an App Password (not your normal password).
    """
    conn = get_db()
    cfg = conn.execute("SELECT * FROM company_settings WHERE id=1").fetchone()
    conn.close()

    smtp_host = (cfg["smtp_host"] or "").strip() if cfg else ""
    smtp_port = int(cfg["smtp_port"] or 587) if cfg else 587
    smtp_user = (cfg["smtp_user"] or "").strip() if cfg else ""
    smtp_pass = (cfg["smtp_pass"] or "").strip() if cfg else ""
    from_addr = (cfg["smtp_from"] or smtp_user or "noreply@hamco.local").strip() if cfg else "noreply@hamco.local"

    subject = "HEMS — Your Password Reset Code"
    body = (
        f"Hello {user_name},\n\n"
        f"A password reset was requested for your HEMS account.\n\n"
        f"Your verification code is:\n\n"
        f"        {code}\n\n"
        f"This code expires in 10 minutes.\n"
        f"If you did not request a reset, ignore this email.\n\n"
        f"— HAMCO Enterprise Management System"
    )

    if not smtp_host:
        print(f"\n{'='*55}")
        print(f"[DEV MODE — no SMTP configured]")
        print(f"Reset code for {to_email}:  {code}  (expires 10 min)")
        print(f"Configure SMTP in Company Settings to send real emails.")
        print(f"{'='*55}\n")
        return True

    try:
        msg = MIMEMultipart()
        msg["From"]    = from_addr
        msg["To"]      = to_email
        msg["Subject"] = subject
        msg.attach(MIMEText(body, "plain"))
        with smtplib.SMTP(smtp_host, smtp_port, timeout=15) as server:
            server.ehlo()
            server.starttls()
            server.ehlo()
            if smtp_user and smtp_pass:
                server.login(smtp_user, smtp_pass)
            server.sendmail(from_addr, [to_email], msg.as_string())
        print(f"[EMAIL SENT] Reset code sent to {to_email}")
        return True
    except Exception as e:
        print(f"[EMAIL ERROR] {e}")
        # Fall back to console so the user isn't blocked during testing
        print(f"[FALLBACK] Reset code for {to_email}: {code}")
        return False


@app.route("/api/smtp-test", methods=["POST"])
@require_permission("admin.edit")
def api_smtp_test():
    user = current_user()
    conn = get_db()
    cfg = conn.execute("SELECT * FROM company_settings WHERE id=1").fetchone()
    conn.close()
    if not cfg or not (cfg["smtp_host"] or "").strip():
        return jsonify({"ok": False, "message": "No SMTP host configured — save SMTP settings first."}), 400
    ok = _send_reset_email(user["email"], "TEST00", user["full_name"])
    if ok:
        return jsonify({"ok": True, "message": f"Test email sent to {user['email']}."})
    return jsonify({"ok": False, "message": "Send failed — check SMTP settings and terminal log."}), 500



def forgot_password_page():
    return render_template("forgot_password.html", step="request", error=None)


@app.route("/verify-code")
def verify_code_page():
    email = request.args.get("email", "")
    return render_template("forgot_password.html", step="verify", email=email, error=None)


@app.route("/api/forgot-password", methods=["POST"])
def api_forgot_password():
    data  = request.get_json(force=True, silent=True) or request.form
    email = (data.get("email") or "").strip().lower()
    if not email:
        return jsonify({"error": "Email is required"}), 400

    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE lower(email)=?", (email,)).fetchone()

    # Always respond the same way — don't reveal whether email exists (security)
    if user:
        # Invalidate any previous unused codes for this user
        conn.execute(
            "UPDATE password_reset_tokens SET used=1 WHERE user_id=? AND used=0",
            (user["id"],)
        )
        code = "".join(random.choices(string.digits, k=6))
        expires_at = (datetime.utcnow() + timedelta(minutes=10)).strftime("%Y-%m-%d %H:%M:%S")
        conn.execute(
            "INSERT INTO password_reset_tokens (user_id, code, expires_at) VALUES (?,?,?)",
            (user["id"], code, expires_at)
        )
        conn.commit()
        _send_reset_email(email, code, user["full_name"])

    conn.close()
    return jsonify({"ok": True, "message": "If that email exists, a code has been sent."})


@app.route("/api/reset-password", methods=["POST"])
def api_reset_password():
    data     = request.get_json(force=True, silent=True) or request.form
    email    = (data.get("email") or "").strip().lower()
    code     = (data.get("code") or "").strip()
    new_pass = data.get("password") or ""

    if not email or not code or not new_pass:
        return jsonify({"error": "Email, code and new password are all required"}), 400
    if len(new_pass) < 8:
        return jsonify({"error": "Password must be at least 8 characters"}), 400

    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE lower(email)=?", (email,)).fetchone()
    if not user:
        conn.close()
        return jsonify({"error": "Invalid code or email"}), 400

    token = conn.execute(
        """SELECT * FROM password_reset_tokens
           WHERE user_id=? AND code=? AND used=0
             AND expires_at > datetime('now')
           ORDER BY created_at DESC LIMIT 1""",
        (user["id"], code)
    ).fetchone()

    if not token:
        conn.close()
        return jsonify({"error": "Code is invalid or has expired. Request a new one."}), 400

    # Mark token used and update password
    conn.execute("UPDATE password_reset_tokens SET used=1 WHERE id=?", (token["id"],))
    from werkzeug.security import generate_password_hash
    conn.execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(new_pass), user["id"]))
    # Revoke all active sessions so the old password can't be reused
    conn.execute("UPDATE sessions SET revoked=1 WHERE user_id=?", (user["id"],))
    conn.commit()
    conn.close()
    log_audit(user["id"], "password_reset_via_code", "user", user["id"])
    return jsonify({"ok": True})



# =======================================================================
# WAREHOUSE MODULE
# =======================================================================

def _ref_number(prefix):
    """Generate a sequential reference number like RCV-2026-0001."""
    import time
    return f"{prefix}-{time.strftime('%Y')}-{int(time.time()*1000)%100000:05d}"


def _check_alerts(conn, product_id, warehouse_id):
    """Re-evaluate stock alerts for a product+warehouse after any stock change."""
    row = conn.execute(
        """SELECT s.qty, p.reorder_level, p.name
           FROM stock s JOIN products p ON p.id=s.product_id
           WHERE s.product_id=? AND s.warehouse_id=?""",
        (product_id, warehouse_id)
    ).fetchone()
    if not row:
        return
    qty, threshold, pname = row["qty"], row["reorder_level"], row["name"]

    # Resolve existing open alerts if stock is now OK
    if qty > threshold:
        conn.execute(
            """UPDATE stock_alerts SET resolved=1, resolved_at=datetime('now')
               WHERE product_id=? AND warehouse_id=? AND resolved=0
               AND alert_type IN ('low_stock','out_of_stock')""",
            (product_id, warehouse_id)
        )
        return

    alert_type = "out_of_stock" if qty <= 0 else "low_stock"
    existing = conn.execute(
        "SELECT id FROM stock_alerts WHERE product_id=? AND warehouse_id=? AND alert_type=? AND resolved=0",
        (product_id, warehouse_id, alert_type)
    ).fetchone()
    if not existing:
        conn.execute(
            "INSERT INTO stock_alerts (product_id, warehouse_id, alert_type, current_qty, threshold) VALUES (?,?,?,?,?)",
            (product_id, warehouse_id, alert_type, qty, threshold)
        )
        print(f"[ALERT] {alert_type}: {pname} — {qty} remaining (threshold {threshold})")


# ── Pages ──

@app.route("/warehouse")
def warehouse_page():
    user = current_user()
    if not user:
        return redirect(url_for("login_page"))
    if "warehouse.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    warehouses = conn.execute("SELECT * FROM warehouses WHERE is_active=1 ORDER BY name").fetchall()
    alerts = conn.execute(
        """SELECT sa.*, p.name AS product_name, p.sku, w.name AS warehouse_name
           FROM stock_alerts sa
           JOIN products p ON p.id=sa.product_id
           JOIN warehouses w ON w.id=sa.warehouse_id
           WHERE sa.resolved=0 ORDER BY sa.created_at DESC""",
    ).fetchall()
    total_products = conn.execute("SELECT COUNT(*) AS c FROM products WHERE is_active=1").fetchone()["c"]
    total_value = conn.execute(
        "SELECT COALESCE(SUM(s.qty),0) AS v FROM stock s"
    ).fetchone()["v"]
    conn.close()
    can_create = "warehouse.create" in get_user_permissions(user["id"])
    return render_template("warehouse.html",
        warehouses=warehouses, alerts=alerts,
        total_products=total_products, total_value=total_value,
        can_create=can_create)


@app.route("/warehouse/inventory")
def warehouse_inventory_page():
    user = current_user()
    if not user:
        return redirect(url_for("login_page"))
    if "warehouse.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    wh_id = request.args.get("warehouse_id", type=int)
    q = request.args.get("q", "").strip()
    warehouses = conn.execute("SELECT * FROM warehouses WHERE is_active=1 ORDER BY name").fetchall()
    query = """
        SELECT s.qty, p.id AS product_id, p.sku, p.barcode, p.name AS product_name,
               p.unit, p.reorder_level, p.buy_price, p.category_id,
               c.name AS category,
               w.id AS warehouse_id, w.name AS warehouse_name
        FROM stock s
        JOIN products p ON p.id=s.product_id
        JOIN warehouses w ON w.id=s.warehouse_id
        LEFT JOIN product_categories c ON c.id=p.category_id
        WHERE p.is_active=1
    """
    params = []
    if wh_id:
        query += " AND s.warehouse_id=?"
        params.append(wh_id)
    if q:
        query += " AND (p.name LIKE ? OR p.sku LIKE ? OR p.barcode LIKE ?)"
        params += [f"%{q}%", f"%{q}%", f"%{q}%"]
    query += " ORDER BY p.name"
    inventory = conn.execute(query, params).fetchall()
    categories = conn.execute("SELECT * FROM product_categories ORDER BY name").fetchall()
    can_create = "warehouse.create" in get_user_permissions(user["id"])
    can_edit   = "warehouse.edit"   in get_user_permissions(user["id"])
    conn.close()
    return render_template("warehouse_inventory.html",
        inventory=inventory, warehouses=warehouses, categories=categories,
        selected_wh=wh_id, q=q, can_create=can_create, can_edit=can_edit)


@app.route("/warehouse/receive")
def warehouse_receive_page():
    user = current_user()
    if not user:
        return redirect(url_for("login_page"))
    if "warehouse.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    receipts = conn.execute(
        """SELECT r.*, w.name AS warehouse_name,
               (SELECT COUNT(*) FROM stock_receipt_lines WHERE receipt_id=r.id) AS line_count
           FROM stock_receipts r JOIN warehouses w ON w.id=r.warehouse_id
           ORDER BY r.created_at DESC LIMIT 50"""
    ).fetchall()
    warehouses = conn.execute("SELECT * FROM warehouses WHERE is_active=1 ORDER BY name").fetchall()
    products = conn.execute("SELECT id, sku, name, unit, barcode FROM products WHERE is_active=1 ORDER BY name").fetchall()
    can_create = "warehouse.create" in get_user_permissions(user["id"])
    conn.close()
    return render_template("warehouse_receive.html",
        receipts=receipts, warehouses=warehouses, products=products, can_create=can_create)


@app.route("/warehouse/transfers")
def warehouse_transfers_page():
    user = current_user()
    if not user:
        return redirect(url_for("login_page"))
    if "warehouse.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    transfers = conn.execute(
        """SELECT t.*, wf.name AS from_name, wt.name AS to_name,
               (SELECT COUNT(*) FROM stock_transfer_lines WHERE transfer_id=t.id) AS line_count
           FROM stock_transfers t
           JOIN warehouses wf ON wf.id=t.from_warehouse_id
           JOIN warehouses wt ON wt.id=t.to_warehouse_id
           ORDER BY t.created_at DESC LIMIT 50"""
    ).fetchall()
    warehouses = conn.execute("SELECT * FROM warehouses WHERE is_active=1 ORDER BY name").fetchall()
    products = conn.execute("SELECT id, sku, name, unit, barcode FROM products WHERE is_active=1 ORDER BY name").fetchall()
    can_create = "warehouse.create" in get_user_permissions(user["id"])
    conn.close()
    return render_template("warehouse_transfers.html",
        transfers=transfers, warehouses=warehouses, products=products, can_create=can_create)


@app.route("/warehouse/batches")
def warehouse_batches_page():
    user = current_user()
    if not user:
        return redirect(url_for("login_page"))
    if "warehouse.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    batches = conn.execute(
        """SELECT b.*, p.name AS product_name, p.sku, p.unit, w.name AS warehouse_name
           FROM batches b
           JOIN products p ON p.id=b.product_id
           JOIN warehouses w ON w.id=b.warehouse_id
           WHERE b.qty > 0
           ORDER BY b.expiry_date ASC, p.name"""
    ).fetchall()
    conn.close()
    return render_template("warehouse_batches.html", batches=batches)


# ── APIs ──

@app.route("/warehouse/reports")
def warehouse_reports_page():
    user = current_user()
    if not user:
        return redirect(url_for("login_page"))
    if "warehouse.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    # Month filter (default current month)
    month = request.args.get("month", datetime.utcnow().strftime("%Y-%m"))
    month_start = month + "-01"
    month_end   = month + "-31"

    # Receipts this period
    receipts = conn.execute(
        """SELECT r.ref_number, r.received_date, r.supplier, w.name AS warehouse_name,
               COUNT(l.id) AS lines, SUM(l.qty * l.unit_cost) AS total_value
           FROM stock_receipts r
           JOIN warehouses w ON w.id=r.warehouse_id
           LEFT JOIN stock_receipt_lines l ON l.receipt_id=r.id
           WHERE r.received_date BETWEEN ? AND ?
           GROUP BY r.id ORDER BY r.received_date DESC""",
        (month_start, month_end)
    ).fetchall()

    # Transfers this period
    transfers = conn.execute(
        """SELECT t.ref_number, t.transfer_date, wf.name AS from_name, wt.name AS to_name,
               COUNT(l.id) AS lines, SUM(l.qty_actual) AS total_qty
           FROM stock_transfers t
           JOIN warehouses wf ON wf.id=t.from_warehouse_id
           JOIN warehouses wt ON wt.id=t.to_warehouse_id
           LEFT JOIN stock_transfer_lines l ON l.transfer_id=t.id
           WHERE t.transfer_date BETWEEN ? AND ?
           GROUP BY t.id ORDER BY t.transfer_date DESC""",
        (month_start, month_end)
    ).fetchall()

    # Stock value by warehouse (qty × buy_price)
    stock_value = conn.execute(
        """SELECT w.name AS warehouse_name,
               SUM(s.qty) AS total_qty,
               SUM(s.qty * COALESCE(p.buy_price,0)) AS total_value,
               COUNT(DISTINCT s.product_id) AS product_count
           FROM stock s
           JOIN warehouses w ON w.id=s.warehouse_id
           JOIN products p ON p.id=s.product_id
           WHERE p.is_active=1
           GROUP BY w.id ORDER BY w.name""",
    ).fetchall()

    # Low / out of stock
    low_stock = conn.execute(
        """SELECT p.sku, p.name, p.unit, p.buy_price, p.reorder_level,
               s.qty, w.name AS warehouse_name
           FROM stock s JOIN products p ON p.id=s.product_id
           JOIN warehouses w ON w.id=s.warehouse_id
           WHERE p.is_active=1 AND s.qty <= p.reorder_level
           ORDER BY s.qty ASC""",
    ).fetchall()

    # Top received products this period
    top_received = conn.execute(
        """SELECT p.sku, p.name, SUM(l.qty) AS total_received,
               SUM(l.qty * l.unit_cost) AS total_cost
           FROM stock_receipt_lines l
           JOIN products p ON p.id=l.product_id
           JOIN stock_receipts r ON r.id=l.receipt_id
           WHERE r.received_date BETWEEN ? AND ?
           GROUP BY p.id ORDER BY total_received DESC LIMIT 10""",
        (month_start, month_end)
    ).fetchall()

    conn.close()
    return render_template("warehouse_reports.html",
        month=month, receipts=receipts, transfers=transfers,
        stock_value=stock_value, low_stock=low_stock, top_received=top_received)


@app.route("/api/warehouse/products/<int:product_id>", methods=["PUT"])
@require_permission("warehouse.edit")
def api_update_product(product_id):
    data = request.get_json(force=True)
    conn = get_db()
    if not conn.execute("SELECT id FROM products WHERE id=?", (product_id,)).fetchone():
        conn.close()
        return jsonify({"error": "product not found"}), 404

    allowed = ["name", "barcode", "unit", "description", "buy_price", "reorder_level",
               "category_id", "is_active"]
    sets, values = [], []
    for f in allowed:
        if f in data:
            sets.append(f"{f}=?")
            values.append(data[f])
    if sets:
        conn.execute(f"UPDATE products SET {','.join(sets)} WHERE id=?", values + [product_id])
        conn.commit()
    conn.close()
    log_audit(current_user()["id"], "update_product", "product", product_id)
    return jsonify({"ok": True})


@app.route("/api/warehouse/products/<int:product_id>/add-stock", methods=["POST"])
@require_permission("warehouse.create")
def api_quick_add_stock(product_id):
    """Quick stock addition without a full receipt form."""
    data = request.get_json(force=True)
    warehouse_id = data.get("warehouse_id")
    qty          = float(data.get("qty", 0))
    if not warehouse_id or qty <= 0:
        return jsonify({"error": "warehouse_id and qty > 0 required"}), 400

    conn = get_db()
    if not conn.execute("SELECT id FROM products WHERE id=?", (product_id,)).fetchone():
        conn.close()
        return jsonify({"error": "product not found"}), 404

    ref = _ref_number("RCV")
    cur = conn.execute(
        "INSERT INTO stock_receipts (ref_number, warehouse_id, supplier, received_date, notes, status, created_by) VALUES (?,?,?,date('now'),?,?,?)",
        (ref, warehouse_id, data.get("supplier", "Quick Add"),
         data.get("notes", "Quick stock addition"), "confirmed", current_user()["id"])
    )
    receipt_id = cur.lastrowid
    batch_num  = (data.get("batch_number") or "").strip() or None
    expiry     = data.get("expiry_date") or None

    conn.execute(
        "INSERT INTO stock_receipt_lines (receipt_id, product_id, batch_number, expiry_date, qty, unit_cost) VALUES (?,?,?,?,?,?)",
        (receipt_id, product_id, batch_num, expiry, qty, float(data.get("unit_cost", 0)))
    )
    conn.execute(
        "INSERT INTO stock (product_id, warehouse_id, qty) VALUES (?,?,?) ON CONFLICT(product_id,warehouse_id) DO UPDATE SET qty=qty+?",
        (product_id, warehouse_id, qty, qty)
    )
    if batch_num:
        conn.execute(
            """INSERT INTO batches (product_id, warehouse_id, batch_number, expiry_date, qty, received_date, receipt_id)
               VALUES (?,?,?,?,?,date('now'),?)
               ON CONFLICT(product_id,warehouse_id,batch_number) DO UPDATE SET qty=qty+?""",
            (product_id, warehouse_id, batch_num, expiry, qty, receipt_id, qty)
        )
    _check_alerts(conn, product_id, warehouse_id)
    conn.commit()

    # Return new qty
    new_qty = conn.execute(
        "SELECT qty FROM stock WHERE product_id=? AND warehouse_id=?",
        (product_id, warehouse_id)
    ).fetchone()["qty"]
    conn.close()
    log_audit(current_user()["id"], "quick_add_stock", "product", product_id)
    return jsonify({"ok": True, "ref_number": ref, "new_qty": new_qty}), 201


@app.route("/api/warehouse/products", methods=["POST"])
@require_permission("warehouse.create")
def api_create_product():
    data = request.get_json(force=True)
    if not data.get("sku") or not data.get("name"):
        return jsonify({"error": "sku and name are required"}), 400
    conn = get_db()
    if conn.execute("SELECT id FROM products WHERE sku=?", (data["sku"],)).fetchone():
        conn.close()
        return jsonify({"error": "SKU already exists"}), 409
    cur = conn.execute(
        "INSERT INTO products (sku, barcode, name, category_id, unit, reorder_level, description, buy_price) VALUES (?,?,?,?,?,?,?,?)",
        (data["sku"], data.get("barcode", data["sku"]),
         data["name"], data.get("category_id"),
         data.get("unit", "pcs"), float(data.get("reorder_level", 0)),
         data.get("description"), float(data.get("buy_price", 0)))
    )
    pid = cur.lastrowid
    # Initialize stock=0 in every warehouse
    for wh in conn.execute("SELECT id FROM warehouses"):
        conn.execute("INSERT OR IGNORE INTO stock (product_id, warehouse_id, qty) VALUES (?,?,0)",
                     (pid, wh["id"]))
    conn.commit()
    conn.close()
    log_audit(current_user()["id"], "create_product", "product", pid)
    return jsonify({"id": pid}), 201


@app.route("/api/warehouse/receipts", methods=["POST"])
@require_permission("warehouse.create")
def api_create_receipt():
    data = request.get_json(force=True)
    if not data.get("warehouse_id") or not data.get("received_date"):
        return jsonify({"error": "warehouse_id and received_date required"}), 400
    lines = data.get("lines", [])
    if not lines:
        return jsonify({"error": "at least one line item required"}), 400

    conn = get_db()
    ref = _ref_number("RCV")
    cur = conn.execute(
        "INSERT INTO stock_receipts (ref_number, warehouse_id, supplier, received_date, notes, status, created_by) VALUES (?,?,?,?,?,?,?)",
        (ref, data["warehouse_id"], data.get("supplier"), data["received_date"],
         data.get("notes"), "confirmed", current_user()["id"])
    )
    receipt_id = cur.lastrowid

    for line in lines:
        pid = int(line["product_id"])
        qty = float(line["qty"])
        if qty <= 0:
            continue
        batch_num = (line.get("batch_number") or "").strip() or None
        expiry    = line.get("expiry_date") or None
        conn.execute(
            "INSERT INTO stock_receipt_lines (receipt_id, product_id, batch_number, expiry_date, qty, unit_cost) VALUES (?,?,?,?,?,?)",
            (receipt_id, pid, batch_num, expiry, qty, float(line.get("unit_cost", 0)))
        )
        # Update stock
        conn.execute(
            "INSERT INTO stock (product_id, warehouse_id, qty) VALUES (?,?,?) ON CONFLICT(product_id,warehouse_id) DO UPDATE SET qty=qty+?",
            (pid, data["warehouse_id"], qty, qty)
        )
        # Update or create batch
        if batch_num:
            conn.execute(
                """INSERT INTO batches (product_id, warehouse_id, batch_number, expiry_date, qty, received_date, receipt_id)
                   VALUES (?,?,?,?,?,?,?)
                   ON CONFLICT(product_id,warehouse_id,batch_number) DO UPDATE SET qty=qty+?, expiry_date=COALESCE(?,expiry_date)""",
                (pid, data["warehouse_id"], batch_num, expiry, qty,
                 data["received_date"], receipt_id, qty, expiry)
            )
        _check_alerts(conn, pid, data["warehouse_id"])

    conn.commit()
    conn.close()
    log_audit(current_user()["id"], "create_receipt", "stock_receipt", receipt_id)
    return jsonify({"id": receipt_id, "ref_number": ref}), 201


@app.route("/api/warehouse/transfers", methods=["POST"])
@require_permission("warehouse.create")
def api_create_transfer():
    data = request.get_json(force=True)
    required = ["from_warehouse_id", "to_warehouse_id", "transfer_date"]
    missing = [f for f in required if not data.get(f)]
    if missing:
        return jsonify({"error": f"missing: {missing}"}), 400
    if data["from_warehouse_id"] == data["to_warehouse_id"]:
        return jsonify({"error": "from and to warehouse must be different"}), 400
    lines = data.get("lines", [])
    if not lines:
        return jsonify({"error": "at least one line item required"}), 400

    conn = get_db()
    # Stock check
    for line in lines:
        pid = int(line["product_id"])
        qty = float(line["qty"])
        avail = conn.execute(
            "SELECT COALESCE(qty,0) AS q FROM stock WHERE product_id=? AND warehouse_id=?",
            (pid, data["from_warehouse_id"])
        ).fetchone()
        if not avail or avail["q"] < qty:
            pname = conn.execute("SELECT name FROM products WHERE id=?", (pid,)).fetchone()["name"]
            conn.close()
            return jsonify({"error": f"Insufficient stock for '{pname}': available {avail['q'] if avail else 0}, requested {qty}"}), 409

    ref = _ref_number("TRF")
    cur = conn.execute(
        "INSERT INTO stock_transfers (ref_number, from_warehouse_id, to_warehouse_id, transfer_date, notes, status, created_by) VALUES (?,?,?,?,?,?,?)",
        (ref, data["from_warehouse_id"], data["to_warehouse_id"],
         data["transfer_date"], data.get("notes"), "pending", current_user()["id"])
    )
    tid = cur.lastrowid

    for line in lines:
        pid = int(line["product_id"])
        qty = float(line["qty"])
        batch_num = line.get("batch_number") or None
        conn.execute(
            "INSERT INTO stock_transfer_lines (transfer_id, product_id, batch_number, qty_requested, qty_actual) VALUES (?,?,?,?,?)",
            (tid, pid, batch_num, qty, qty)
        )
        # Stock does NOT move until approved by destination warehouse

    conn.commit()
    conn.close()
    log_audit(current_user()["id"], "create_transfer", "stock_transfer", tid)
    return jsonify({"id": tid, "ref_number": ref, "status": "pending",
                    "message": "Transfer pending approval by destination warehouse"}), 201


@app.route("/api/warehouse/alerts/<int:alert_id>/resolve", methods=["POST"])
@require_permission("warehouse.edit")
def api_resolve_alert(alert_id):
    conn = get_db()
    conn.execute("UPDATE stock_alerts SET resolved=1, resolved_at=datetime('now') WHERE id=?", (alert_id,))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.route("/api/warehouse/stock-by-barcode")
@require_permission("warehouse.view")
def api_stock_by_barcode():
    bc = request.args.get("barcode", "").strip()
    if not bc:
        return jsonify({"error": "barcode required"}), 400
    conn = get_db()
    rows = conn.execute(
        """SELECT s.qty, p.id AS product_id, p.sku, p.name, p.unit, p.barcode, p.reorder_level,
               w.id AS warehouse_id, w.name AS warehouse_name
           FROM stock s
           JOIN products p ON p.id=s.product_id
           JOIN warehouses w ON w.id=s.warehouse_id
           WHERE p.barcode=? OR p.sku=?""",
        (bc, bc)
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])



# =======================================================================
# STAFF / HR MODULE
# =======================================================================

def _emp_number(conn):
    last = conn.execute(
        "SELECT employee_number FROM employees ORDER BY id DESC LIMIT 1"
    ).fetchone()
    if last:
        try:
            n = int(last["employee_number"].split("-")[1]) + 1
        except Exception:
            n = 1
    else:
        n = 1
    return f"EMP-{n:03d}"


def _business_days(start, end):
    """Count working days (Mon-Fri) between two date strings inclusive."""
    from datetime import date, timedelta
    d1 = date.fromisoformat(start)
    d2 = date.fromisoformat(end)
    count = 0
    cur = d1
    while cur <= d2:
        if cur.weekday() < 5:
            count += 1
        cur += timedelta(days=1)
    return count


# ── Pages ──

@app.route("/hr")
def hr_overview_page():
    user = current_user()
    if not user:
        return redirect(url_for("login_page"))
    if "hr.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    total_emp   = conn.execute("SELECT COUNT(*) AS c FROM employees WHERE status='active'").fetchone()["c"]
    on_leave    = conn.execute("SELECT COUNT(*) AS c FROM employees WHERE status='on_leave'").fetchone()["c"]
    pending_lv  = conn.execute("SELECT COUNT(*) AS c FROM leave_requests WHERE status='pending'").fetchone()["c"]
    open_jobs   = conn.execute("SELECT COUNT(*) AS c FROM recruitment_jobs WHERE status='open'").fetchone()["c"]
    today       = datetime.utcnow().strftime("%Y-%m-%d")
    present_today = conn.execute(
        "SELECT COUNT(*) AS c FROM attendance WHERE work_date=? AND status='present'", (today,)
    ).fetchone()["c"]
    recent_emp  = conn.execute(
        "SELECT * FROM employees ORDER BY created_at DESC LIMIT 5"
    ).fetchall()
    pending_leaves = conn.execute(
        """SELECT lr.*, e.full_name, e.job_title, lt.name AS leave_type_name
           FROM leave_requests lr
           JOIN employees e ON e.id=lr.employee_id
           JOIN leave_types lt ON lt.id=lr.leave_type_id
           WHERE lr.status='pending' ORDER BY lr.created_at DESC LIMIT 10"""
    ).fetchall()
    conn.close()
    can_approve = "hr.approve" in get_user_permissions(user["id"])
    return render_template("hr_overview.html",
        total_emp=total_emp, on_leave=on_leave, pending_lv=pending_lv,
        open_jobs=open_jobs, present_today=present_today,
        recent_emp=recent_emp, pending_leaves=pending_leaves,
        can_approve=can_approve)


@app.route("/hr/employees")
def hr_employees_page():
    user = current_user()
    if not user:
        return redirect(url_for("login_page"))
    if "hr.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    q      = request.args.get("q","").strip()
    dept   = request.args.get("dept","").strip()
    status = request.args.get("status","active")
    sql    = "SELECT e.*, b.name AS branch_name FROM employees e LEFT JOIN branches b ON b.id=e.branch_id WHERE 1=1"
    params = []
    if status:
        sql += " AND e.status=?"; params.append(status)
    if q:
        sql += " AND (e.full_name LIKE ? OR e.employee_number LIKE ? OR e.job_title LIKE ?)"
        params += [f"%{q}%", f"%{q}%", f"%{q}%"]
    if dept:
        sql += " AND e.department=?"; params.append(dept)
    sql += " ORDER BY e.employee_number"
    employees   = conn.execute(sql, params).fetchall()
    departments = [r["department"] for r in conn.execute(
        "SELECT DISTINCT department FROM employees WHERE department IS NOT NULL ORDER BY department"
    ).fetchall()]
    branches    = conn.execute("SELECT * FROM branches WHERE is_active=1 ORDER BY name").fetchall()
    can_create  = "hr.create" in get_user_permissions(user["id"])
    can_edit    = "hr.edit"   in get_user_permissions(user["id"])
    conn.close()
    return render_template("hr_employees.html",
        employees=employees, departments=departments, branches=branches,
        q=q, dept=dept, status=status, can_create=can_create, can_edit=can_edit)


@app.route("/hr/employees/<int:emp_id>")
def hr_employee_detail_page(emp_id):
    user = current_user()
    if not user:
        return redirect(url_for("login_page"))
    if "hr.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    emp = conn.execute(
        "SELECT e.*, b.name AS branch_name FROM employees e LEFT JOIN branches b ON b.id=e.branch_id WHERE e.id=?",
        (emp_id,)
    ).fetchone()
    if not emp:
        conn.close(); return "Employee not found", 404
    year = datetime.utcnow().year
    attendance = conn.execute(
        "SELECT * FROM attendance WHERE employee_id=? ORDER BY work_date DESC LIMIT 60", (emp_id,)
    ).fetchall()
    leave_balances = conn.execute(
        """SELECT lb.*, lt.name, lt.is_paid FROM leave_balances lb
           JOIN leave_types lt ON lt.id=lb.leave_type_id
           WHERE lb.employee_id=? AND lb.year=?""", (emp_id, year)
    ).fetchall()
    leave_requests = conn.execute(
        """SELECT lr.*, lt.name AS leave_type_name FROM leave_requests lr
           JOIN leave_types lt ON lt.id=lr.leave_type_id
           WHERE lr.employee_id=? ORDER BY lr.created_at DESC LIMIT 20""", (emp_id,)
    ).fetchall()
    payroll_history = conn.execute(
        """SELECT pr.*, pp.period_label FROM payroll_records pr
           JOIN payroll_periods pp ON pp.id=pr.period_id
           WHERE pr.employee_id=? ORDER BY pp.year DESC, pp.month DESC LIMIT 12""", (emp_id,)
    ).fetchall()
    reviews = conn.execute(
        "SELECT * FROM performance_reviews WHERE employee_id=? ORDER BY created_at DESC LIMIT 10", (emp_id,)
    ).fetchall()
    contracts = conn.execute(
        "SELECT * FROM employee_contracts WHERE employee_id=? ORDER BY start_date DESC", (emp_id,)
    ).fetchall()
    training = conn.execute(
        """SELECT te.*, tp.title, tp.start_date, tp.end_date FROM training_enrollments te
           JOIN training_programs tp ON tp.id=te.program_id
           WHERE te.employee_id=? ORDER BY tp.start_date DESC""", (emp_id,)
    ).fetchall()
    leave_types = conn.execute("SELECT * FROM leave_types ORDER BY name").fetchall()
    branches    = conn.execute("SELECT * FROM branches WHERE is_active=1 ORDER BY name").fetchall()
    perms       = get_user_permissions(user["id"])
    can_edit    = "hr.edit"    in perms
    can_create  = "hr.create"  in perms
    can_approve = "hr.approve" in perms
    conn.close()
    return render_template("hr_employee_detail.html",
        emp=emp, attendance=attendance, leave_balances=leave_balances,
        leave_requests=leave_requests, payroll_history=payroll_history,
        reviews=reviews, contracts=contracts, training=training,
        leave_types=leave_types, branches=branches,
        can_edit=can_edit, can_create=can_create, can_approve=can_approve)


@app.route("/hr/attendance")
def hr_attendance_page():
    user = current_user()
    if not user:
        return redirect(url_for("login_page"))
    if "hr.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    date_filter = request.args.get("date", datetime.utcnow().strftime("%Y-%m-%d"))
    records = conn.execute(
        """SELECT a.*, e.full_name, e.job_title, e.department
           FROM attendance a JOIN employees e ON e.id=a.employee_id
           WHERE a.work_date=? ORDER BY e.full_name""", (date_filter,)
    ).fetchall()
    employees   = conn.execute("SELECT * FROM employees WHERE status='active' ORDER BY full_name").fetchall()
    summary     = {r["status"]: 0 for r in records}
    for r in records:
        summary[r["status"]] = summary.get(r["status"], 0) + 1
    can_create = "hr.create" in get_user_permissions(user["id"])
    conn.close()
    return render_template("hr_attendance.html",
        records=records, employees=employees, date_filter=date_filter,
        summary=summary, can_create=can_create)


@app.route("/hr/leave")
def hr_leave_page():
    user = current_user()
    if not user:
        return redirect(url_for("login_page"))
    if "hr.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    status_filter = request.args.get("status", "pending")
    requests = conn.execute(
        """SELECT lr.*, e.full_name, e.job_title, lt.name AS leave_type_name, lt.is_paid
           FROM leave_requests lr
           JOIN employees e ON e.id=lr.employee_id
           JOIN leave_types lt ON lt.id=lr.leave_type_id
           WHERE (? = '' OR lr.status=?)
           ORDER BY lr.created_at DESC""",
        (status_filter, status_filter)
    ).fetchall()
    leave_types = conn.execute("SELECT * FROM leave_types ORDER BY name").fetchall()
    employees   = conn.execute("SELECT id, full_name, employee_number FROM employees WHERE status='active' ORDER BY full_name").fetchall()
    can_create  = "hr.create"  in get_user_permissions(user["id"])
    can_approve = "hr.approve" in get_user_permissions(user["id"])
    conn.close()
    return render_template("hr_leave.html",
        requests=requests, leave_types=leave_types, employees=employees,
        status_filter=status_filter, can_create=can_create, can_approve=can_approve)


@app.route("/hr/payroll")
def hr_payroll_page():
    user = current_user()
    if not user:
        return redirect(url_for("login_page"))
    if "hr.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    periods = conn.execute(
        "SELECT * FROM payroll_periods ORDER BY year DESC, month DESC"
    ).fetchall()
    period_id = request.args.get("period_id", type=int)
    records = []
    selected_period = None
    if period_id:
        selected_period = conn.execute("SELECT * FROM payroll_periods WHERE id=?", (period_id,)).fetchone()
        records = conn.execute(
            """SELECT pr.*, e.full_name, e.job_title, e.department, e.employee_number
               FROM payroll_records pr JOIN employees e ON e.id=pr.employee_id
               WHERE pr.period_id=? ORDER BY e.employee_number""", (period_id,)
        ).fetchall()
    can_create = "hr.create"  in get_user_permissions(user["id"])
    can_approve = "hr.approve" in get_user_permissions(user["id"])
    conn.close()
    return render_template("hr_payroll.html",
        periods=periods, records=records, selected_period=selected_period,
        period_id=period_id, can_create=can_create, can_approve=can_approve)


@app.route("/hr/recruitment")
def hr_recruitment_page():
    user = current_user()
    if not user:
        return redirect(url_for("login_page"))
    if "hr.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    jobs = conn.execute(
        """SELECT j.*, b.name AS branch_name,
               (SELECT COUNT(*) FROM recruitment_applicants WHERE job_id=j.id) AS applicant_count
           FROM recruitment_jobs j LEFT JOIN branches b ON b.id=j.branch_id
           ORDER BY j.created_at DESC"""
    ).fetchall()
    job_id = request.args.get("job_id", type=int)
    applicants = []
    selected_job = None
    if job_id:
        selected_job = conn.execute("SELECT * FROM recruitment_jobs WHERE id=?", (job_id,)).fetchone()
        applicants   = conn.execute(
            "SELECT * FROM recruitment_applicants WHERE job_id=? ORDER BY applied_at DESC", (job_id,)
        ).fetchall()
    branches   = conn.execute("SELECT * FROM branches WHERE is_active=1 ORDER BY name").fetchall()
    can_create = "hr.create" in get_user_permissions(user["id"])
    can_edit   = "hr.edit"   in get_user_permissions(user["id"])
    conn.close()
    return render_template("hr_recruitment.html",
        jobs=jobs, applicants=applicants, selected_job=selected_job,
        job_id=job_id, branches=branches, can_create=can_create, can_edit=can_edit)


@app.route("/hr/performance")
def hr_performance_page():
    user = current_user()
    if not user:
        return redirect(url_for("login_page"))
    if "hr.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    reviews = conn.execute(
        """SELECT pr.*, e.full_name, e.job_title, e.employee_number
           FROM performance_reviews pr JOIN employees e ON e.id=pr.employee_id
           ORDER BY pr.created_at DESC"""
    ).fetchall()
    employees  = conn.execute("SELECT id, full_name, employee_number, job_title FROM employees WHERE status='active' ORDER BY full_name").fetchall()
    can_create = "hr.create" in get_user_permissions(user["id"])
    can_edit   = "hr.edit"   in get_user_permissions(user["id"])
    conn.close()
    return render_template("hr_performance.html",
        reviews=reviews, employees=employees, can_create=can_create, can_edit=can_edit)


@app.route("/hr/training")
def hr_training_page():
    user = current_user()
    if not user:
        return redirect(url_for("login_page"))
    if "hr.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    programs = conn.execute(
        """SELECT tp.*,
               (SELECT COUNT(*) FROM training_enrollments WHERE program_id=tp.id) AS enrolled_count
           FROM training_programs tp ORDER BY tp.start_date DESC"""
    ).fetchall()
    prog_id  = request.args.get("program_id", type=int)
    enrollments = []
    selected_prog = None
    if prog_id:
        selected_prog = conn.execute("SELECT * FROM training_programs WHERE id=?", (prog_id,)).fetchone()
        enrollments   = conn.execute(
            """SELECT te.*, e.full_name, e.employee_number, e.job_title
               FROM training_enrollments te JOIN employees e ON e.id=te.employee_id
               WHERE te.program_id=? ORDER BY e.full_name""", (prog_id,)
        ).fetchall()
    employees  = conn.execute("SELECT id, full_name, employee_number FROM employees WHERE status='active' ORDER BY full_name").fetchall()
    can_create = "hr.create" in get_user_permissions(user["id"])
    can_edit   = "hr.edit"   in get_user_permissions(user["id"])
    conn.close()
    return render_template("hr_training.html",
        programs=programs, enrollments=enrollments, selected_prog=selected_prog,
        prog_id=prog_id, employees=employees, can_create=can_create, can_edit=can_edit)


# ── HR APIs ──

@app.route("/api/hr/employees", methods=["POST"])
@require_permission("hr.create")
def api_create_employee():
    data = request.get_json(force=True)
    if not data.get("full_name") or not data.get("job_title"):
        return jsonify({"error": "full_name and job_title are required"}), 400
    conn = get_db()
    emp_num = data.get("employee_number") or _emp_number(conn)
    if conn.execute("SELECT id FROM employees WHERE employee_number=?", (emp_num,)).fetchone():
        conn.close()
        return jsonify({"error": "Employee number already exists"}), 409
    cur = conn.execute(
        """INSERT INTO employees
           (employee_number, full_name, gender, date_of_birth, nationality, national_id,
            phone, email, address, emergency_contact_name, emergency_contact_phone,
            branch_id, department, job_title, employment_type, date_joined,
            basic_salary, housing_allowance, transport_allowance, other_allowance)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (emp_num, data["full_name"], data.get("gender"), data.get("date_of_birth"),
         data.get("nationality"), data.get("national_id"),
         data.get("phone"), data.get("email"), data.get("address"),
         data.get("emergency_contact_name"), data.get("emergency_contact_phone"),
         data.get("branch_id"), data.get("department"), data["job_title"],
         data.get("employment_type","full_time"), data.get("date_joined"),
         float(data.get("basic_salary",0)), float(data.get("housing_allowance",0)),
         float(data.get("transport_allowance",0)), float(data.get("other_allowance",0)))
    )
    eid = cur.lastrowid
    # Initialize annual leave balance for current year
    year = datetime.utcnow().year
    for lt in conn.execute("SELECT id, days_per_year FROM leave_types WHERE days_per_year > 0"):
        conn.execute(
            "INSERT OR IGNORE INTO leave_balances (employee_id, leave_type_id, year, allocated) VALUES (?,?,?,?)",
            (eid, lt["id"], year, lt["days_per_year"])
        )
    conn.commit()
    conn.close()
    log_audit(current_user()["id"], "create_employee", "employee", eid)
    return jsonify({"id": eid, "employee_number": emp_num}), 201


@app.route("/api/hr/employees/<int:emp_id>", methods=["PUT"])
@require_permission("hr.edit")
def api_update_employee(emp_id):
    data = request.get_json(force=True)
    conn = get_db()
    if not conn.execute("SELECT id FROM employees WHERE id=?", (emp_id,)).fetchone():
        conn.close(); return jsonify({"error": "not found"}), 404
    allowed = ["full_name","gender","date_of_birth","nationality","national_id","phone","email",
               "address","emergency_contact_name","emergency_contact_phone","branch_id",
               "department","job_title","employment_type","date_joined","date_ended","status",
               "basic_salary","housing_allowance","transport_allowance","other_allowance"]
    sets, vals = [], []
    for f in allowed:
        if f in data:
            sets.append(f"{f}=?"); vals.append(data[f])
    if sets:
        conn.execute(f"UPDATE employees SET {','.join(sets)} WHERE id=?", vals+[emp_id])
        conn.commit()
    conn.close()
    log_audit(current_user()["id"], "update_employee", "employee", emp_id)
    return jsonify({"ok": True})


@app.route("/api/hr/attendance", methods=["POST"])
@require_permission("hr.create")
def api_log_attendance():
    data = request.get_json(force=True)
    if not data.get("employee_id") or not data.get("work_date"):
        return jsonify({"error": "employee_id and work_date are required"}), 400
    hours = None
    if data.get("check_in") and data.get("check_out"):
        try:
            from datetime import datetime as dt
            ci = dt.strptime(data["check_in"], "%H:%M")
            co = dt.strptime(data["check_out"], "%H:%M")
            diff = (co - ci).seconds / 3600
            hours = round(diff, 2) if diff > 0 else None
        except Exception:
            pass
    conn = get_db()
    try:
        conn.execute(
            """INSERT INTO attendance
               (employee_id, work_date, check_in, check_out, status, hours_worked, notes, recorded_by)
               VALUES (?,?,?,?,?,?,?,?)
               ON CONFLICT(employee_id, work_date) DO UPDATE SET
               check_in=excluded.check_in, check_out=excluded.check_out,
               status=excluded.status, hours_worked=excluded.hours_worked,
               notes=excluded.notes""",
            (data["employee_id"], data["work_date"], data.get("check_in"), data.get("check_out"),
             data.get("status","present"), hours, data.get("notes"), current_user()["id"])
        )
        conn.commit()
    except Exception as e:
        conn.close(); return jsonify({"error": str(e)}), 400
    conn.close()
    return jsonify({"ok": True}), 201


@app.route("/api/hr/leave", methods=["POST"])
@require_permission("hr.create")
def api_create_leave():
    data = request.get_json(force=True)
    required = ["employee_id","leave_type_id","start_date","end_date"]
    missing = [f for f in required if not data.get(f)]
    if missing: return jsonify({"error": f"missing: {missing}"}), 400

    days = _business_days(data["start_date"], data["end_date"])
    if days <= 0: return jsonify({"error": "end_date must be after start_date"}), 400

    conn = get_db()
    year = int(data["start_date"][:4])
    lt   = conn.execute("SELECT * FROM leave_types WHERE id=?", (data["leave_type_id"],)).fetchone()
    if lt and lt["days_per_year"] > 0:
        bal = conn.execute(
            "SELECT * FROM leave_balances WHERE employee_id=? AND leave_type_id=? AND year=?",
            (data["employee_id"], data["leave_type_id"], year)
        ).fetchone()
        remaining = (bal["allocated"] - bal["used"]) if bal else 0
        if remaining < days:
            conn.close()
            return jsonify({"error": f"Insufficient balance: {remaining:.1f} days available, {days} requested"}), 409

    cur = conn.execute(
        """INSERT INTO leave_requests
           (employee_id, leave_type_id, start_date, end_date, days, reason, status)
           VALUES (?,?,?,?,?,?,?)""",
        (data["employee_id"], data["leave_type_id"], data["start_date"],
         data["end_date"], days, data.get("reason"), "pending")
    )
    lid = cur.lastrowid
    conn.commit(); conn.close()
    return jsonify({"id": lid, "days": days}), 201


@app.route("/api/hr/leave/<int:leave_id>/review", methods=["POST"])
@require_permission("hr.approve")
def api_review_leave(leave_id):
    data   = request.get_json(force=True)
    action = data.get("action")  # approve | reject
    if action not in ("approve","reject"):
        return jsonify({"error": "action must be approve or reject"}), 400
    conn = get_db()
    req  = conn.execute("SELECT * FROM leave_requests WHERE id=?", (leave_id,)).fetchone()
    if not req: conn.close(); return jsonify({"error": "not found"}), 404
    if req["status"] != "pending":
        conn.close(); return jsonify({"error": "already reviewed"}), 409

    new_status = "approved" if action == "approve" else "rejected"
    conn.execute(
        "UPDATE leave_requests SET status=?, reviewed_by=?, reviewed_at=datetime('now'), review_notes=? WHERE id=?",
        (new_status, current_user()["id"], data.get("notes"), leave_id)
    )
    if new_status == "approved":
        # Deduct from balance
        year = int(req["start_date"][:4])
        conn.execute(
            "UPDATE leave_balances SET used=used+? WHERE employee_id=? AND leave_type_id=? AND year=?",
            (req["days"], req["employee_id"], req["leave_type_id"], year)
        )
        conn.execute("UPDATE employees SET status='on_leave' WHERE id=? AND status='active'",
                     (req["employee_id"],))
    conn.commit(); conn.close()
    log_audit(current_user()["id"], f"leave_{action}", "leave_request", leave_id)
    return jsonify({"ok": True})


@app.route("/api/hr/payroll/run", methods=["POST"])
@require_permission("hr.approve")
def api_run_payroll():
    data  = request.get_json(force=True)
    month = int(data.get("month", datetime.utcnow().month))
    year  = int(data.get("year",  datetime.utcnow().year))
    label = f"{year}-{month:02d}"
    working_days = 26  # standard working days assumption

    conn = get_db()
    if conn.execute("SELECT id FROM payroll_periods WHERE period_label=?", (label,)).fetchone():
        conn.close(); return jsonify({"error": f"Payroll for {label} already exists"}), 409

    cur = conn.execute(
        "INSERT INTO payroll_periods (period_label, month, year, status, processed_at, processed_by) VALUES (?,?,?,?,datetime('now'),?)",
        (label, month, year, "processed", current_user()["id"])
    )
    period_id = cur.lastrowid
    employees = conn.execute("SELECT * FROM employees WHERE status IN ('active','on_leave')").fetchall()

    for emp in employees:
        gross = (emp["basic_salary"] or 0) + (emp["housing_allowance"] or 0) + \
                (emp["transport_allowance"] or 0) + (emp["other_allowance"] or 0)
        # Count absences this month
        period_start = f"{year}-{month:02d}-01"
        period_end   = f"{year}-{month:02d}-31"
        absences = conn.execute(
            "SELECT COUNT(*) AS c FROM attendance WHERE employee_id=? AND work_date BETWEEN ? AND ? AND status='absent'",
            (emp["id"], period_start, period_end)
        ).fetchone()["c"]
        days_worked = working_days - absences
        absence_ded = round((gross / working_days) * absences, 2) if working_days > 0 else 0
        total_ded   = absence_ded
        net         = gross - total_ded
        conn.execute(
            """INSERT INTO payroll_records
               (period_id, employee_id, basic_salary, housing_allowance, transport_allowance,
                other_allowance, gross_salary, absence_deduction, total_deductions, net_salary,
                days_worked, days_absent)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            (period_id, emp["id"], emp["basic_salary"] or 0, emp["housing_allowance"] or 0,
             emp["transport_allowance"] or 0, emp["other_allowance"] or 0,
             gross, absence_ded, total_ded, net, days_worked, absences)
        )

    conn.commit()
    count = conn.execute("SELECT COUNT(*) AS c FROM payroll_records WHERE period_id=?", (period_id,)).fetchone()["c"]
    conn.close()
    return jsonify({"ok": True, "period_id": period_id, "employees_processed": count}), 201


@app.route("/api/hr/recruitment/jobs", methods=["POST"])
@require_permission("hr.create")
def api_create_job():
    data = request.get_json(force=True)
    if not data.get("title"): return jsonify({"error": "title is required"}), 400
    conn = get_db()
    cur  = conn.execute(
        "INSERT INTO recruitment_jobs (title, department, branch_id, job_type, description, requirements, vacancies, deadline, status, created_by) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (data["title"], data.get("department"), data.get("branch_id"),
         data.get("job_type","full_time"), data.get("description"), data.get("requirements"),
         int(data.get("vacancies",1)), data.get("deadline"), "open", current_user()["id"])
    )
    jid = cur.lastrowid; conn.commit(); conn.close()
    return jsonify({"id": jid}), 201


@app.route("/api/hr/recruitment/jobs/<int:job_id>/applicants", methods=["POST"])
@require_permission("hr.create")
def api_add_applicant(job_id):
    data = request.get_json(force=True)
    if not data.get("full_name"): return jsonify({"error": "full_name is required"}), 400
    conn = get_db()
    cur  = conn.execute(
        "INSERT INTO recruitment_applicants (job_id, full_name, email, phone, experience_years, status, notes) VALUES (?,?,?,?,?,?,?)",
        (job_id, data["full_name"], data.get("email"), data.get("phone"),
         int(data.get("experience_years",0)), "applied", data.get("notes"))
    )
    aid = cur.lastrowid; conn.commit(); conn.close()
    return jsonify({"id": aid}), 201


@app.route("/api/hr/recruitment/applicants/<int:app_id>", methods=["PUT"])
@require_permission("hr.edit")
def api_update_applicant(app_id):
    data = request.get_json(force=True)
    conn = get_db()
    for f in ["status","notes"]:
        if f in data:
            conn.execute(f"UPDATE recruitment_applicants SET {f}=? WHERE id=?", (data[f], app_id))
    conn.commit(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/hr/performance", methods=["POST"])
@require_permission("hr.create")
def api_create_review():
    data = request.get_json(force=True)
    if not data.get("employee_id") or not data.get("review_period"):
        return jsonify({"error": "employee_id and review_period required"}), 400
    scores = [data.get(f) for f in ["work_quality","productivity","teamwork","punctuality","initiative"]]
    valid  = [s for s in scores if s is not None]
    overall = round(sum(valid)/len(valid), 1) if valid else None
    conn = get_db()
    cur  = conn.execute(
        """INSERT INTO performance_reviews
           (employee_id, review_period, reviewer_id, work_quality, productivity, teamwork,
            punctuality, initiative, overall_score, strengths, areas_for_improvement, goals_next_period)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
        (data["employee_id"], data["review_period"], current_user()["id"],
         data.get("work_quality"), data.get("productivity"), data.get("teamwork"),
         data.get("punctuality"), data.get("initiative"), overall,
         data.get("strengths"), data.get("areas_for_improvement"), data.get("goals_next_period"))
    )
    rid = cur.lastrowid; conn.commit(); conn.close()
    return jsonify({"id": rid, "overall_score": overall}), 201


@app.route("/api/hr/training/programs", methods=["POST"])
@require_permission("hr.create")
def api_create_training():
    data = request.get_json(force=True)
    if not data.get("title"): return jsonify({"error": "title is required"}), 400
    conn = get_db()
    cur  = conn.execute(
        "INSERT INTO training_programs (title, description, trainer, start_date, end_date, location, max_participants, status, created_by) VALUES (?,?,?,?,?,?,?,?,?)",
        (data["title"], data.get("description"), data.get("trainer"),
         data.get("start_date"), data.get("end_date"), data.get("location"),
         data.get("max_participants"), data.get("status","upcoming"), current_user()["id"])
    )
    pid = cur.lastrowid; conn.commit(); conn.close()
    return jsonify({"id": pid}), 201


@app.route("/api/hr/training/programs/<int:prog_id>/enroll", methods=["POST"])
@require_permission("hr.create")
def api_enroll_training(prog_id):
    data = request.get_json(force=True)
    emp_ids = data.get("employee_ids", [])
    if not emp_ids: return jsonify({"error": "employee_ids required"}), 400
    conn = get_db()
    enrolled = 0
    for eid in emp_ids:
        try:
            conn.execute(
                "INSERT OR IGNORE INTO training_enrollments (program_id, employee_id, status) VALUES (?,?,?)",
                (prog_id, eid, "enrolled")
            )
            enrolled += 1
        except Exception:
            pass
    conn.commit(); conn.close()
    return jsonify({"ok": True, "enrolled": enrolled}), 201


@app.route("/api/hr/contracts", methods=["POST"])
@require_permission("hr.create")
def api_create_contract():
    data = request.get_json(force=True)
    if not data.get("employee_id") or not data.get("contract_type") or not data.get("start_date"):
        return jsonify({"error": "employee_id, contract_type and start_date required"}), 400
    conn = get_db()
    cur  = conn.execute(
        "INSERT INTO employee_contracts (employee_id, contract_type, start_date, end_date, salary, notes) VALUES (?,?,?,?,?,?)",
        (data["employee_id"], data["contract_type"], data["start_date"],
         data.get("end_date"), data.get("salary"), data.get("notes"))
    )
    cid = cur.lastrowid; conn.commit(); conn.close()
    return jsonify({"id": cid}), 201


# =======================================================================
# SPARE PARTS MODULE
# =======================================================================

def _sp_ref(prefix, conn):
    import time
    return f"{prefix}-{time.strftime('%Y')}-{int(time.time()*1000)%100000:05d}"

def _customer_balance(conn, customer_id):
    row = conn.execute(
        "SELECT COALESCE(SUM(amount),0) AS bal FROM sp_credit_ledger WHERE customer_id=?",
        (customer_id,)
    ).fetchone()
    return row["bal"] if row else 0

def _loan_balance(conn, loan_id):
    loan = conn.execute("SELECT principal, total_paid FROM sp_loans WHERE id=?", (loan_id,)).fetchone()
    if not loan: return 0
    return (loan["principal"] or 0) - (loan["total_paid"] or 0)

@app.route("/spare-parts")
def sp_overview_page():
    user = current_user()
    if not user: return redirect(url_for("login_page"))
    if "spare_parts.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    today = datetime.utcnow().strftime("%Y-%m-%d")
    today_sales = conn.execute(
        "SELECT COALESCE(SUM(total_amount),0) AS v, COUNT(*) AS c FROM sp_sales WHERE sale_date=?", (today,)
    ).fetchone()
    open_session = conn.execute(
        "SELECT * FROM sp_pos_sessions WHERE session_date=? AND status='open'", (today,)
    ).fetchone()
    low_stock = conn.execute(
        "SELECT COUNT(*) AS c FROM sp_products WHERE stock_qty <= reorder_level AND is_active=1"
    ).fetchone()["c"]
    active_loans = conn.execute(
        "SELECT COUNT(*) AS c FROM sp_loans WHERE status='active'"
    ).fetchone()["c"]
    overdue_loans = conn.execute(
        "SELECT l.*, c.name AS customer_name, (l.principal - l.total_paid) AS balance "
        "FROM sp_loans l JOIN sp_customers c ON c.id=l.customer_id "
        "WHERE l.status='active' AND l.due_date < ? ORDER BY l.due_date", (today,)
    ).fetchall()
    recent_sales = conn.execute(
        "SELECT s.*, c.name AS customer_name FROM sp_sales s "
        "LEFT JOIN sp_customers c ON c.id=s.customer_id ORDER BY s.created_at DESC LIMIT 10"
    ).fetchall()
    conn.close()
    can_create = "spare_parts.create" in get_user_permissions(user["id"])
    return render_template("sp_overview.html",
        today=today, today_sales=today_sales, open_session=open_session,
        low_stock=low_stock, active_loans=active_loans, overdue_loans=overdue_loans,
        recent_sales=recent_sales, can_create=can_create)


@app.route("/spare-parts/pos")
def sp_pos_page():
    user = current_user()
    if not user: return redirect(url_for("login_page"))
    if "spare_parts.create" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    products = conn.execute(
        "SELECT * FROM sp_products WHERE is_active=1 AND stock_qty > 0 ORDER BY name"
    ).fetchall()
    customers = conn.execute(
        "SELECT * FROM sp_customers WHERE is_active=1 ORDER BY name"
    ).fetchall()
    today = datetime.utcnow().strftime("%Y-%m-%d")
    session_row = conn.execute(
        "SELECT * FROM sp_pos_sessions WHERE session_date=? AND status='open'", (today,)
    ).fetchone()
    conn.close()
    return render_template("sp_pos.html",
        products=products, customers=customers, session_row=session_row, today=today)


@app.route("/spare-parts/inventory")
def sp_inventory_page():
    user = current_user()
    if not user: return redirect(url_for("login_page"))
    if "spare_parts.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    q = request.args.get("q","").strip()
    sql = "SELECT * FROM sp_products WHERE is_active=1"
    params = []
    if q:
        sql += " AND (name LIKE ? OR sku LIKE ? OR barcode LIKE ? OR category LIKE ?)"
        params += [f"%{q}%"]*4
    sql += " ORDER BY name"
    products = conn.execute(sql, params).fetchall()
    can_create = "spare_parts.create" in get_user_permissions(user["id"])
    can_edit   = "spare_parts.edit"   in get_user_permissions(user["id"])
    conn.close()
    return render_template("sp_inventory.html", products=products, q=q, can_create=can_create, can_edit=can_edit)


@app.route("/spare-parts/customers")
def sp_customers_page():
    user = current_user()
    if not user: return redirect(url_for("login_page"))
    if "spare_parts.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    customers = conn.execute("SELECT * FROM sp_customers ORDER BY name").fetchall()
    cust_id = request.args.get("cust_id", type=int)
    ledger = []
    selected = None
    if cust_id:
        selected = conn.execute("SELECT * FROM sp_customers WHERE id=?", (cust_id,)).fetchone()
        ledger = conn.execute(
            "SELECT * FROM sp_credit_ledger WHERE customer_id=? ORDER BY created_at DESC LIMIT 50", (cust_id,)
        ).fetchall()
    can_create = "spare_parts.create" in get_user_permissions(user["id"])
    conn.close()
    return render_template("sp_customers.html",
        customers=customers, selected=selected, ledger=ledger,
        cust_id=cust_id, can_create=can_create)


@app.route("/spare-parts/loans")
def sp_loans_page():
    user = current_user()
    if not user: return redirect(url_for("login_page"))
    if "spare_parts.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    status_filter = request.args.get("status","active")
    today = datetime.utcnow().strftime("%Y-%m-%d")
    loans = conn.execute(
        """SELECT l.*, c.name AS customer_name, c.customer_type,
               (l.principal - l.total_paid) AS balance,
               CASE WHEN l.due_date < ? AND l.status='active' THEN 1 ELSE 0 END AS is_overdue
           FROM sp_loans l JOIN sp_customers c ON c.id=l.customer_id
           WHERE (? = '' OR l.status=?)
           ORDER BY l.created_at DESC""",
        (today, status_filter, status_filter)
    ).fetchall()
    customers = conn.execute("SELECT * FROM sp_customers WHERE is_active=1 ORDER BY name").fetchall()
    loan_id = request.args.get("loan_id", type=int)
    payments = []
    selected_loan = None
    if loan_id:
        selected_loan = conn.execute(
            "SELECT l.*, c.name AS customer_name, (l.principal-l.total_paid) AS balance "
            "FROM sp_loans l JOIN sp_customers c ON c.id=l.customer_id WHERE l.id=?", (loan_id,)
        ).fetchone()
        payments = conn.execute(
            "SELECT * FROM sp_loan_payments WHERE loan_id=? ORDER BY payment_date DESC", (loan_id,)
        ).fetchall()
    can_create = "spare_parts.create" in get_user_permissions(user["id"])
    conn.close()
    return render_template("sp_loans.html",
        loans=loans, customers=customers, loan_id=loan_id,
        selected_loan=selected_loan, payments=payments,
        status_filter=status_filter, can_create=can_create)


# ── Spare Parts APIs ──

@app.route("/api/sp/session/open", methods=["POST"])
@require_permission("spare_parts.create")
def api_sp_open_session():
    data  = request.get_json(force=True)
    today = datetime.utcnow().strftime("%Y-%m-%d")
    conn  = get_db()
    if conn.execute("SELECT id FROM sp_pos_sessions WHERE session_date=? AND status='open'", (today,)).fetchone():
        conn.close(); return jsonify({"error": "Session already open for today"}), 409
    cur = conn.execute(
        "INSERT INTO sp_pos_sessions (session_date, opened_by, opening_cash, status) VALUES (?,?,?,?)",
        (today, current_user()["id"], float(data.get("opening_cash",0)), "open")
    )
    sid = cur.lastrowid; conn.commit(); conn.close()
    return jsonify({"id": sid}), 201


@app.route("/api/sp/session/<int:sid>/close", methods=["POST"])
@require_permission("spare_parts.create")
def api_sp_close_session(sid):
    data = request.get_json(force=True)
    conn = get_db()
    totals = conn.execute(
        """SELECT COALESCE(SUM(CASE WHEN payment_type='cash' THEN total_amount ELSE 0 END),0) AS cash_total,
                  COALESCE(SUM(CASE WHEN payment_type='credit' THEN total_amount ELSE 0 END),0) AS credit_total,
                  COALESCE(SUM(total_amount),0) AS grand_total, COUNT(*) AS txn_count
           FROM sp_sales WHERE session_id=?""", (sid,)
    ).fetchone()
    conn.execute(
        """UPDATE sp_pos_sessions SET status='closed', closed_by=?, closing_cash=?,
           total_cash_sales=?, total_credit_sales=?, total_sales=?, transaction_count=?
           WHERE id=?""",
        (current_user()["id"], float(data.get("closing_cash",0)),
         totals["cash_total"], totals["credit_total"], totals["grand_total"],
         totals["txn_count"], sid)
    )
    conn.commit(); conn.close()
    return jsonify({"ok": True, "total_sales": totals["grand_total"], "transactions": totals["txn_count"]})


@app.route("/api/sp/sales", methods=["POST"])
@require_permission("spare_parts.create")
def api_sp_create_sale():
    data  = request.get_json(force=True)
    items = data.get("items", [])
    if not items: return jsonify({"error": "At least one item required"}), 400

    conn = get_db()
    # Validate stock for each item
    for item in items:
        pid = int(item["product_id"])
        qty = float(item["qty"])
        prod = conn.execute("SELECT * FROM sp_products WHERE id=?", (pid,)).fetchone()
        if not prod:
            conn.close(); return jsonify({"error": f"Product {pid} not found"}), 404
        if prod["stock_qty"] < qty:
            conn.close()
            return jsonify({"error": f"Insufficient stock for '{prod['name']}': {prod['stock_qty']} available"}), 409

    ref        = _sp_ref("SALE", conn)
    today      = datetime.utcnow().strftime("%Y-%m-%d")
    subtotal   = 0.0
    disc_pct   = float(data.get("discount_pct", 0))
    payment    = data.get("payment_type", "cash")
    cust_id    = data.get("customer_id") or None
    session_id = data.get("session_id") or None

    # Build sale
    cur = conn.execute(
        "INSERT INTO sp_sales (ref_number, session_id, customer_id, sale_date, payment_type, discount_pct, notes, created_by) VALUES (?,?,?,?,?,?,?,?)",
        (ref, session_id, cust_id, today, payment, disc_pct, data.get("notes"), current_user()["id"])
    )
    sale_id = cur.lastrowid

    for item in items:
        pid   = int(item["product_id"])
        qty   = float(item["qty"])
        prod  = conn.execute("SELECT * FROM sp_products WHERE id=?", (pid,)).fetchone()
        price = float(item.get("unit_price", prod["sell_price"]))
        item_disc = float(item.get("discount_pct", 0))
        line  = round(qty * price * (1 - item_disc/100), 2)
        subtotal += line
        conn.execute(
            "INSERT INTO sp_sale_items (sale_id, product_id, qty, unit_price, discount_pct, line_total) VALUES (?,?,?,?,?,?)",
            (sale_id, pid, qty, price, item_disc, line)
        )
        # Deduct stock
        conn.execute("UPDATE sp_products SET stock_qty = stock_qty - ? WHERE id=?", (qty, pid))

    disc_amount = round(subtotal * disc_pct / 100, 2)
    total       = round(subtotal - disc_amount, 2)
    cash_paid   = float(data.get("cash_paid", total if payment == "cash" else 0))
    credit_amt  = round(total - cash_paid, 2) if payment in ("credit","mixed") else 0

    conn.execute(
        "UPDATE sp_sales SET subtotal=?, discount_amount=?, total_amount=?, cash_paid=?, credit_amount=? WHERE id=?",
        (subtotal, disc_amount, total, cash_paid, credit_amt, sale_id)
    )

    # Post to credit ledger if customer credit
    if credit_amt > 0 and cust_id:
        bal = _customer_balance(conn, cust_id)
        new_bal = bal + credit_amt
        cust = conn.execute("SELECT credit_limit FROM sp_customers WHERE id=?", (cust_id,)).fetchone()
        if cust and cust["credit_limit"] > 0 and new_bal > cust["credit_limit"]:
            conn.close()
            return jsonify({"error": f"Credit limit exceeded. Limit: {cust['credit_limit']}, Current balance: {bal:.2f}, New charge: {credit_amt}"}), 409
        conn.execute(
            "INSERT INTO sp_credit_ledger (customer_id, transaction_type, ref, amount, balance_after, created_by) VALUES (?,?,?,?,?,?)",
            (cust_id, "sale", ref, credit_amt, new_bal, current_user()["id"])
        )

    # Update session totals
    if session_id:
        conn.execute(
            "UPDATE sp_pos_sessions SET total_sales=total_sales+?, transaction_count=transaction_count+1, "
            "total_cash_sales=total_cash_sales+?, total_credit_sales=total_credit_sales+? WHERE id=?",
            (total, cash_paid, credit_amt, session_id)
        )

    conn.commit()
    conn.close()
    return jsonify({"id": sale_id, "ref_number": ref, "total": total, "credit_amount": credit_amt}), 201


@app.route("/api/sp/products", methods=["POST"])
@require_permission("spare_parts.create")
def api_sp_create_product():
    data = request.get_json(force=True)
    if not data.get("sku") or not data.get("name"):
        return jsonify({"error": "sku and name required"}), 400
    conn = get_db()
    if conn.execute("SELECT id FROM sp_products WHERE sku=?", (data["sku"],)).fetchone():
        conn.close(); return jsonify({"error": "SKU already exists"}), 409
    cur = conn.execute(
        "INSERT INTO sp_products (sku,barcode,name,category,unit,buy_price,sell_price,stock_qty,reorder_level) VALUES (?,?,?,?,?,?,?,?,?)",
        (data["sku"], data.get("barcode"), data["name"], data.get("category"),
         data.get("unit","pcs"), float(data.get("buy_price",0)), float(data.get("sell_price",0)),
         float(data.get("stock_qty",0)), float(data.get("reorder_level",0)))
    )
    pid = cur.lastrowid; conn.commit(); conn.close()
    return jsonify({"id": pid}), 201


@app.route("/api/sp/products/<int:pid>", methods=["PUT"])
@require_permission("spare_parts.edit")
def api_sp_update_product(pid):
    data = request.get_json(force=True)
    conn = get_db()
    if not conn.execute("SELECT id FROM sp_products WHERE id=?", (pid,)).fetchone():
        conn.close(); return jsonify({"error": "not found"}), 404
    fields = ["name","barcode","category","unit","buy_price","sell_price","stock_qty","reorder_level","is_active"]
    sets, vals = [], []
    for f in fields:
        if f in data: sets.append(f"{f}=?"); vals.append(data[f])
    if sets: conn.execute(f"UPDATE sp_products SET {','.join(sets)} WHERE id=?", vals+[pid])
    conn.commit(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/sp/customers", methods=["POST"])
@require_permission("spare_parts.create")
def api_sp_create_customer():
    data = request.get_json(force=True)
    if not data.get("name"): return jsonify({"error": "name required"}), 400
    conn = get_db()
    ref = _sp_ref("CUST", conn)
    cur = conn.execute(
        "INSERT INTO sp_customers (ref,name,phone,email,address,credit_limit,customer_type,notes) VALUES (?,?,?,?,?,?,?,?)",
        (ref, data["name"], data.get("phone"), data.get("email"), data.get("address"),
         float(data.get("credit_limit",0)), data.get("customer_type","walk_in"), data.get("notes"))
    )
    cid = cur.lastrowid; conn.commit(); conn.close()
    return jsonify({"id": cid, "ref": ref}), 201


@app.route("/api/sp/credits/payment", methods=["POST"])
@require_permission("spare_parts.create")
def api_sp_credit_payment():
    data = request.get_json(force=True)
    cust_id = data.get("customer_id")
    amount  = float(data.get("amount", 0))
    if not cust_id or amount <= 0:
        return jsonify({"error": "customer_id and amount > 0 required"}), 400
    conn  = get_db()
    bal   = _customer_balance(conn, cust_id)
    new_b = bal - amount
    conn.execute(
        "INSERT INTO sp_credit_ledger (customer_id, transaction_type, ref, amount, balance_after, notes, created_by) VALUES (?,?,?,?,?,?,?)",
        (cust_id, "payment", data.get("ref",""), -amount, new_b, data.get("notes"), current_user()["id"])
    )
    conn.commit(); conn.close()
    return jsonify({"ok": True, "new_balance": new_b}), 201


@app.route("/api/sp/loans", methods=["POST"])
@require_permission("spare_parts.create")
def api_sp_create_loan():
    data = request.get_json(force=True)
    required = ["customer_id","principal","start_date"]
    missing = [f for f in required if not data.get(f)]
    if missing: return jsonify({"error": f"missing: {missing}"}), 400
    conn = get_db()
    ref  = _sp_ref("LOAN", conn)
    cur  = conn.execute(
        "INSERT INTO sp_loans (ref_number,customer_id,loan_type,principal,interest_rate,start_date,due_date,status,notes,created_by) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (ref, data["customer_id"], data.get("loan_type","general"),
         float(data["principal"]), float(data.get("interest_rate",0)),
         data["start_date"], data.get("due_date"), "active", data.get("notes"), current_user()["id"])
    )
    lid = cur.lastrowid; conn.commit(); conn.close()
    return jsonify({"id": lid, "ref_number": ref}), 201


@app.route("/api/sp/loans/<int:loan_id>/payment", methods=["POST"])
@require_permission("spare_parts.create")
def api_sp_loan_payment(loan_id):
    data   = request.get_json(force=True)
    amount = float(data.get("amount", 0))
    if amount <= 0: return jsonify({"error": "amount > 0 required"}), 400
    conn = get_db()
    loan = conn.execute("SELECT * FROM sp_loans WHERE id=?", (loan_id,)).fetchone()
    if not loan: conn.close(); return jsonify({"error": "loan not found"}), 404
    conn.execute(
        "INSERT INTO sp_loan_payments (loan_id, payment_date, amount, notes, created_by) VALUES (?,?,?,?,?)",
        (loan_id, data.get("payment_date", datetime.utcnow().strftime("%Y-%m-%d")),
         amount, data.get("notes"), current_user()["id"])
    )
    new_paid = (loan["total_paid"] or 0) + amount
    balance  = (loan["principal"] or 0) - new_paid
    new_status = "paid" if balance <= 0 else "active"
    conn.execute("UPDATE sp_loans SET total_paid=?, status=? WHERE id=?", (new_paid, new_status, loan_id))
    conn.commit(); conn.close()
    return jsonify({"ok": True, "new_balance": max(balance, 0), "status": new_status}), 201

# =======================================================================
# FUEL MODULE
# =======================================================================

def _fuel_ref(conn):
    import time
    return f"FUEL-{time.strftime('%Y%m%d')}-{int(time.time()*1000)%10000:04d}"

def _current_fuel_price(conn, fuel_type):
    row = conn.execute(
        "SELECT price_per_litre FROM fuel_prices WHERE fuel_type=? ORDER BY effective_from DESC LIMIT 1",
        (fuel_type,)
    ).fetchone()
    return row["price_per_litre"] if row else 0

@app.route("/fuel")
def fuel_overview_page():
    user = current_user()
    if not user: return redirect(url_for("login_page"))
    if "fuel.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    today = datetime.utcnow().strftime("%Y-%m-%d")
    today_sales = conn.execute(
        "SELECT COALESCE(SUM(total_amount),0) AS rev, COALESCE(SUM(litres),0) AS ltrs FROM fuel_sales WHERE sale_date=?", (today,)
    ).fetchone()
    pumps = conn.execute("SELECT * FROM fuel_pumps WHERE is_active=1 ORDER BY pump_number").fetchall()
    today_closing = conn.execute("SELECT * FROM fuel_daily_closing WHERE closing_date=?", (today,)).fetchone()
    recent_sales = conn.execute(
        "SELECT s.*, p.pump_number, c.name AS customer_name FROM fuel_sales s "
        "JOIN fuel_pumps p ON p.id=s.pump_id "
        "LEFT JOIN fuel_customers c ON c.id=s.customer_id "
        "ORDER BY s.created_at DESC LIMIT 15"
    ).fetchall()
    prices = conn.execute(
        "SELECT fp.*, MAX(fp.effective_from) FROM fuel_prices fp GROUP BY fp.fuel_type ORDER BY fp.fuel_type"
    ).fetchall()
    can_create = "fuel.create" in get_user_permissions(user["id"])
    can_approve = "fuel.approve" in get_user_permissions(user["id"])
    conn.close()
    return render_template("fuel_overview.html",
        today=today, today_sales=today_sales, pumps=pumps,
        today_closing=today_closing, recent_sales=recent_sales,
        prices=prices, can_create=can_create, can_approve=can_approve)

@app.route("/fuel/pos")
def fuel_pos_page():
    user = current_user()
    if not user: return redirect(url_for("login_page"))
    if "fuel.create" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    pumps = conn.execute("SELECT * FROM fuel_pumps WHERE is_active=1 ORDER BY pump_number").fetchall()
    customers = conn.execute("SELECT * FROM fuel_customers WHERE is_active=1 ORDER BY name").fetchall()
    prices = {}
    for ftype in ["diesel","petrol","kerosene"]:
        prices[ftype] = _current_fuel_price(conn, ftype)
    conn.close()
    return render_template("fuel_pos.html", pumps=pumps, customers=customers, prices=prices)

@app.route("/fuel/credits")
def fuel_credits_page():
    user = current_user()
    if not user: return redirect(url_for("login_page"))
    if "fuel.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    customers = conn.execute("SELECT * FROM fuel_customers WHERE is_active=1 ORDER BY name").fetchall()
    cust_id = request.args.get("cust_id", type=int)
    ledger, selected = [], None
    if cust_id:
        selected = conn.execute("SELECT * FROM fuel_customers WHERE id=?", (cust_id,)).fetchone()
        ledger = conn.execute(
            "SELECT * FROM fuel_credit_ledger WHERE customer_id=? ORDER BY created_at DESC", (cust_id,)
        ).fetchall()
    can_create = "fuel.create" in get_user_permissions(user["id"])
    conn.close()
    return render_template("fuel_credits.html",
        customers=customers, selected=selected, ledger=ledger, cust_id=cust_id, can_create=can_create)

# ── Fuel APIs ──
@app.route("/api/fuel/sales", methods=["POST"])
@require_permission("fuel.create")
def api_fuel_sale():
    data = request.get_json(force=True)
    required = ["pump_id","fuel_type","litres","sale_date"]
    missing = [f for f in required if not data.get(f)]
    if missing: return jsonify({"error": f"missing: {missing}"}), 400
    conn = get_db()
    price = float(data.get("price_per_litre") or _current_fuel_price(conn, data["fuel_type"]))
    litres = float(data["litres"])
    total = round(litres * price, 2)
    ptype = data.get("payment_type","cash")
    ref = _fuel_ref(conn)
    cur = conn.execute(
        "INSERT INTO fuel_sales (ref_number,pump_id,customer_id,sale_date,fuel_type,litres,price_per_litre,total_amount,payment_type,notes,created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (ref, data["pump_id"], data.get("customer_id"), data["sale_date"],
         data["fuel_type"], litres, price, total, ptype, data.get("notes"), current_user()["id"])
    )
    sid = cur.lastrowid
    if ptype == "credit" and data.get("customer_id"):
        cid = data["customer_id"]
        bal = conn.execute("SELECT COALESCE(SUM(amount),0) AS b FROM fuel_credit_ledger WHERE customer_id=?", (cid,)).fetchone()["b"]
        cust = conn.execute("SELECT credit_limit FROM fuel_customers WHERE id=?", (cid,)).fetchone()
        if cust and cust["credit_limit"] > 0 and (bal + total) > cust["credit_limit"]:
            conn.close()
            return jsonify({"error": f"Credit limit exceeded. Available: ${cust['credit_limit']-bal:.2f}"}), 409
        conn.execute(
            "INSERT INTO fuel_credit_ledger (customer_id,transaction_type,ref,amount,balance_after,created_by) VALUES (?,?,?,?,?,?)",
            (cid, "sale", ref, total, bal + total, current_user()["id"])
        )
    conn.commit(); conn.close()
    return jsonify({"id": sid, "ref_number": ref, "total": total}), 201

@app.route("/api/fuel/credits/payment", methods=["POST"])
@require_permission("fuel.create")
def api_fuel_credit_payment():
    data = request.get_json(force=True)
    cid = data.get("customer_id"); amount = float(data.get("amount",0))
    if not cid or amount <= 0: return jsonify({"error": "customer_id and amount required"}), 400
    conn = get_db()
    bal = conn.execute("SELECT COALESCE(SUM(amount),0) AS b FROM fuel_credit_ledger WHERE customer_id=?", (cid,)).fetchone()["b"]
    new_bal = bal - amount
    conn.execute(
        "INSERT INTO fuel_credit_ledger (customer_id,transaction_type,ref,amount,balance_after,notes,created_by) VALUES (?,?,?,?,?,?,?)",
        (cid, "payment", data.get("ref",""), -amount, new_bal, data.get("notes"), current_user()["id"])
    )
    conn.commit(); conn.close()
    return jsonify({"ok": True, "new_balance": new_bal}), 201

@app.route("/api/fuel/prices", methods=["POST"])
@require_permission("fuel.approve")
def api_set_fuel_price():
    data = request.get_json(force=True)
    if not data.get("fuel_type") or not data.get("price_per_litre"):
        return jsonify({"error": "fuel_type and price_per_litre required"}), 400
    conn = get_db()
    conn.execute(
        "INSERT INTO fuel_prices (fuel_type, price_per_litre, effective_from, set_by) VALUES (?,?,?,?)",
        (data["fuel_type"], float(data["price_per_litre"]),
         data.get("effective_from", datetime.utcnow().strftime("%Y-%m-%d")), current_user()["id"])
    )
    conn.commit(); conn.close()
    return jsonify({"ok": True}), 201

@app.route("/api/fuel/daily-close", methods=["POST"])
@require_permission("fuel.approve")
def api_fuel_daily_close():
    data = request.get_json(force=True)
    date = data.get("date", datetime.utcnow().strftime("%Y-%m-%d"))
    conn = get_db()
    if conn.execute("SELECT id FROM fuel_daily_closing WHERE closing_date=?", (date,)).fetchone():
        conn.close(); return jsonify({"error": "Already closed for this date"}), 409
    totals = conn.execute(
        "SELECT COALESCE(SUM(total_amount),0) AS rev, COALESCE(SUM(litres),0) AS ltrs, "
        "COALESCE(SUM(CASE WHEN payment_type='cash' THEN total_amount ELSE 0 END),0) AS cash, "
        "COALESCE(SUM(CASE WHEN payment_type='credit' THEN total_amount ELSE 0 END),0) AS credit "
        "FROM fuel_sales WHERE sale_date=?", (date,)
    ).fetchone()
    conn.execute(
        "INSERT INTO fuel_daily_closing (closing_date,total_litres_sold,total_cash_sales,total_credit_sales,total_revenue,notes,closed_by) VALUES (?,?,?,?,?,?,?)",
        (date, totals["ltrs"], totals["cash"], totals["credit"], totals["rev"], data.get("notes"), current_user()["id"])
    )
    conn.commit(); conn.close()
    return jsonify({"ok": True, "total_revenue": totals["rev"], "total_litres": totals["ltrs"]}), 201

@app.route("/api/fuel/customers", methods=["POST"])
@require_permission("fuel.create")
def api_create_fuel_customer():
    data = request.get_json(force=True)
    if not data.get("name"): return jsonify({"error": "name required"}), 400
    conn = get_db()
    import time; ref = f"FC-{int(time.time()*1000)%100000:05d}"
    cur = conn.execute(
        "INSERT INTO fuel_customers (ref,name,phone,vehicle_plate,credit_limit) VALUES (?,?,?,?,?)",
        (ref, data["name"], data.get("phone"), data.get("vehicle_plate"), float(data.get("credit_limit",0)))
    )
    fid = cur.lastrowid; conn.commit(); conn.close()
    return jsonify({"id": fid, "ref": ref}), 201


# =======================================================================
# CUSTOMER / CRM MODULE
# =======================================================================

def _crm_ref(conn, prefix):
    import time
    return f"{prefix}-{time.strftime('%Y')}-{int(time.time()*1000)%100000:05d}"

def _customer_crm_balance(conn, customer_id):
    row = conn.execute("SELECT COALESCE(SUM(amount),0) AS b FROM customer_ledger WHERE customer_id=?", (customer_id,)).fetchone()
    return row["b"] if row else 0

@app.route("/crm")
def crm_overview_page():
    user = current_user()
    if not user: return redirect(url_for("login_page"))
    if "customer.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    total_customers = conn.execute("SELECT COUNT(*) AS c FROM customers WHERE is_active=1").fetchone()["c"]
    open_quotes = conn.execute("SELECT COUNT(*) AS c FROM quotations WHERE status IN ('draft','sent')").fetchone()["c"]
    active_loans = conn.execute("SELECT COUNT(*) AS c FROM customer_loans WHERE status='active'").fetchone()["c"]
    recent = conn.execute("SELECT * FROM customers ORDER BY created_at DESC LIMIT 8").fetchall()
    recent_quotes = conn.execute(
        "SELECT q.*, c.name AS customer_name FROM quotations q "
        "JOIN customers c ON c.id=q.customer_id ORDER BY q.created_at DESC LIMIT 8"
    ).fetchall()
    conn.close()
    can_create = "customer.create" in get_user_permissions(user["id"])
    return render_template("crm_overview.html",
        total_customers=total_customers, open_quotes=open_quotes, active_loans=active_loans,
        recent=recent, recent_quotes=recent_quotes, can_create=can_create)

@app.route("/crm/customers")
def crm_customers_page():
    user = current_user()
    if not user: return redirect(url_for("login_page"))
    if "customer.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    q = request.args.get("q","").strip()
    sql = "SELECT * FROM customers WHERE is_active=1"
    params = []
    if q:
        sql += " AND (name LIKE ? OR company LIKE ? OR phone LIKE ?)"; params += [f"%{q}%"]*3
    sql += " ORDER BY name"
    customers = conn.execute(sql, params).fetchall()
    can_create = "customer.create" in get_user_permissions(user["id"])
    can_edit   = "customer.edit"   in get_user_permissions(user["id"])
    conn.close()
    return render_template("crm_customers.html", customers=customers, q=q, can_create=can_create, can_edit=can_edit)

@app.route("/crm/customers/<int:cust_id>")
def crm_customer_detail_page(cust_id):
    user = current_user()
    if not user: return redirect(url_for("login_page"))
    if "customer.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    customer = conn.execute("SELECT * FROM customers WHERE id=?", (cust_id,)).fetchone()
    if not customer: conn.close(); return "Not found", 404
    interactions = conn.execute("SELECT * FROM customer_interactions WHERE customer_id=? ORDER BY created_at DESC", (cust_id,)).fetchall()
    quotes = conn.execute("SELECT * FROM quotations WHERE customer_id=? ORDER BY created_at DESC", (cust_id,)).fetchall()
    ledger = conn.execute("SELECT * FROM customer_ledger WHERE customer_id=? ORDER BY created_at DESC LIMIT 30", (cust_id,)).fetchall()
    loans = conn.execute("SELECT * FROM customer_loans WHERE customer_id=? ORDER BY created_at DESC", (cust_id,)).fetchall()
    balance = _customer_crm_balance(conn, cust_id)
    perms = get_user_permissions(user["id"])
    conn.close()
    return render_template("crm_customer_detail.html",
        customer=customer, interactions=interactions, quotes=quotes,
        ledger=ledger, loans=loans, balance=balance,
        can_create="customer.create" in perms, can_edit="customer.edit" in perms)

@app.route("/crm/quotations")
def crm_quotations_page():
    user = current_user()
    if not user: return redirect(url_for("login_page"))
    if "customer.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    quotes = conn.execute(
        "SELECT q.*, c.name AS customer_name FROM quotations q "
        "JOIN customers c ON c.id=q.customer_id ORDER BY q.created_at DESC"
    ).fetchall()
    customers = conn.execute("SELECT id, name FROM customers WHERE is_active=1 ORDER BY name").fetchall()
    quot_id = request.args.get("quot_id", type=int)
    selected_quot, items = None, []
    if quot_id:
        selected_quot = conn.execute("SELECT q.*,c.name AS customer_name FROM quotations q JOIN customers c ON c.id=q.customer_id WHERE q.id=?", (quot_id,)).fetchone()
        items = conn.execute("SELECT * FROM quotation_items WHERE quotation_id=?", (quot_id,)).fetchall()
    can_create = "customer.create" in get_user_permissions(user["id"])
    can_edit   = "customer.edit"   in get_user_permissions(user["id"])
    conn.close()
    return render_template("crm_quotations.html",
        quotes=quotes, customers=customers, quot_id=quot_id,
        selected_quot=selected_quot, items=items, can_create=can_create, can_edit=can_edit)

# ── CRM APIs ──
@app.route("/api/crm/customers", methods=["POST"])
@require_permission("customer.create")
def api_create_customer():
    data = request.get_json(force=True)
    if not data.get("name"): return jsonify({"error": "name required"}), 400
    conn = get_db()
    ref = _crm_ref(conn, "CRM")
    cur = conn.execute(
        "INSERT INTO customers (ref,name,company,phone,email,address,city,customer_type,credit_limit,notes) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (ref, data["name"], data.get("company"), data.get("phone"), data.get("email"),
         data.get("address"), data.get("city"), data.get("customer_type","individual"),
         float(data.get("credit_limit",0)), data.get("notes"))
    )
    cid = cur.lastrowid; conn.commit(); conn.close()
    return jsonify({"id": cid, "ref": ref}), 201

@app.route("/api/crm/customers/<int:cid>", methods=["PUT"])
@require_permission("customer.edit")
def api_update_customer(cid):
    data = request.get_json(force=True)
    fields = ["name","company","phone","email","address","city","customer_type","credit_limit","notes"]
    conn = get_db()
    sets, vals = [], []
    for f in fields:
        if f in data: sets.append(f"{f}=?"); vals.append(data[f])
    if sets: conn.execute(f"UPDATE customers SET {','.join(sets)} WHERE id=?", vals+[cid])
    conn.commit(); conn.close()
    return jsonify({"ok": True})

@app.route("/api/crm/interactions", methods=["POST"])
@require_permission("customer.create")
def api_log_interaction():
    data = request.get_json(force=True)
    if not data.get("customer_id") or not data.get("interaction_type"):
        return jsonify({"error": "customer_id and interaction_type required"}), 400
    conn = get_db()
    cur = conn.execute(
        "INSERT INTO customer_interactions (customer_id,interaction_type,subject,details,outcome,follow_up_date,created_by) VALUES (?,?,?,?,?,?,?)",
        (data["customer_id"], data["interaction_type"], data.get("subject"), data.get("details"),
         data.get("outcome"), data.get("follow_up_date"), current_user()["id"])
    )
    conn.commit(); conn.close()
    return jsonify({"id": cur.lastrowid}), 201

@app.route("/api/crm/quotations", methods=["POST"])
@require_permission("customer.create")
def api_create_quotation():
    data = request.get_json(force=True)
    if not data.get("customer_id"): return jsonify({"error": "customer_id required"}), 400
    items = data.get("items", [])
    conn = get_db()
    ref = _crm_ref(conn, "QUO")
    subtotal = sum(float(i.get("qty",1)) * float(i.get("unit_price",0)) for i in items)
    disc = float(data.get("discount_pct",0)); tax = float(data.get("tax_pct",0))
    total = round(subtotal * (1 - disc/100) * (1 + tax/100), 2)
    cur = conn.execute(
        "INSERT INTO quotations (ref_number,customer_id,quote_date,valid_until,status,subtotal,discount_pct,tax_pct,total_amount,notes,terms,created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (ref, data["customer_id"], data.get("quote_date", datetime.utcnow().strftime("%Y-%m-%d")),
         data.get("valid_until"), "draft", subtotal, disc, tax, total, data.get("notes"), data.get("terms"), current_user()["id"])
    )
    qid = cur.lastrowid
    for item in items:
        qty = float(item.get("qty",1)); price = float(item.get("unit_price",0))
        conn.execute(
            "INSERT INTO quotation_items (quotation_id,description,qty,unit_price,unit,line_total) VALUES (?,?,?,?,?,?)",
            (qid, item.get("description",""), qty, price, item.get("unit","pcs"), round(qty*price,2))
        )
    conn.commit(); conn.close()
    return jsonify({"id": qid, "ref_number": ref, "total": total}), 201

@app.route("/api/crm/quotations/<int:qid>/status", methods=["PUT"])
@require_permission("customer.edit")
def api_update_quote_status(qid):
    data = request.get_json(force=True)
    conn = get_db()
    conn.execute("UPDATE quotations SET status=? WHERE id=?", (data.get("status"), qid))
    conn.commit(); conn.close()
    return jsonify({"ok": True})

@app.route("/api/crm/loans", methods=["POST"])
@require_permission("customer.create")
def api_create_customer_loan():
    data = request.get_json(force=True)
    if not data.get("customer_id") or not data.get("principal"):
        return jsonify({"error": "customer_id and principal required"}), 400
    conn = get_db()
    ref = _crm_ref(conn, "CLOAN")
    cur = conn.execute(
        "INSERT INTO customer_loans (ref_number,customer_id,principal,interest_rate,start_date,due_date,notes,created_by) VALUES (?,?,?,?,?,?,?,?)",
        (ref, data["customer_id"], float(data["principal"]), float(data.get("interest_rate",0)),
         data.get("start_date", datetime.utcnow().strftime("%Y-%m-%d")),
         data.get("due_date"), data.get("notes"), current_user()["id"])
    )
    conn.commit(); conn.close()
    return jsonify({"id": cur.lastrowid, "ref_number": ref}), 201

@app.route("/api/crm/loans/<int:loan_id>/payment", methods=["POST"])
@require_permission("customer.create")
def api_customer_loan_payment(loan_id):
    data = request.get_json(force=True)
    amount = float(data.get("amount",0))
    if amount <= 0: return jsonify({"error": "amount > 0 required"}), 400
    conn = get_db()
    loan = conn.execute("SELECT * FROM customer_loans WHERE id=?", (loan_id,)).fetchone()
    if not loan: conn.close(); return jsonify({"error": "not found"}), 404
    new_paid = (loan["total_paid"] or 0) + amount
    status = "paid" if new_paid >= loan["principal"] else "active"
    conn.execute("UPDATE customer_loans SET total_paid=?, status=? WHERE id=?", (new_paid, status, loan_id))
    conn.execute(
        "INSERT INTO customer_loan_payments (loan_id,payment_date,amount,notes,created_by) VALUES (?,?,?,?,?)",
        (loan_id, data.get("payment_date", datetime.utcnow().strftime("%Y-%m-%d")),
         amount, data.get("notes"), current_user()["id"])
    )
    conn.commit(); conn.close()
    return jsonify({"ok": True, "status": status, "balance": max(0, loan["principal"]-new_paid)}), 201

# =======================================================================
# ACCOUNTING MODULE
# =======================================================================

@app.route("/accounting")
def accounting_overview_page():
    user = current_user()
    if not user: return redirect(url_for("login_page"))
    if "accounting.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    accounts = conn.execute("SELECT * FROM chart_of_accounts WHERE is_active=1 ORDER BY code").fetchall()
    recent_je = conn.execute(
        "SELECT je.*, COUNT(jl.id) AS line_count FROM journal_entries je "
        "LEFT JOIN journal_lines jl ON jl.entry_id=je.id "
        "GROUP BY je.id ORDER BY je.entry_date DESC LIMIT 15"
    ).fetchall()
    # Trial balance: sum debits and credits per account
    trial = conn.execute(
        """SELECT a.code, a.name, a.account_type,
               COALESCE(SUM(jl.debit),0) AS total_debit,
               COALESCE(SUM(jl.credit),0) AS total_credit,
               COALESCE(SUM(jl.debit),0) - COALESCE(SUM(jl.credit),0) AS balance
           FROM chart_of_accounts a
           LEFT JOIN journal_lines jl ON jl.account_id=a.id
           WHERE a.parent_id IS NOT NULL
           GROUP BY a.id ORDER BY a.code"""
    ).fetchall()
    can_create = "accounting.create" in get_user_permissions(user["id"])
    conn.close()
    return render_template("accounting_overview.html",
        accounts=accounts, recent_je=recent_je, trial=trial, can_create=can_create)

@app.route("/api/accounting/journal", methods=["POST"])
@require_permission("accounting.create")
def api_create_journal_entry():
    data = request.get_json(force=True)
    if not data.get("description") or not data.get("entry_date"):
        return jsonify({"error": "description and entry_date required"}), 400
    lines = data.get("lines", [])
    if len(lines) < 2: return jsonify({"error": "At least 2 lines required (debit + credit)"}), 400
    total_debit = sum(float(l.get("debit",0)) for l in lines)
    total_credit = sum(float(l.get("credit",0)) for l in lines)
    if abs(total_debit - total_credit) > 0.01:
        return jsonify({"error": f"Debits ({total_debit:.2f}) must equal Credits ({total_credit:.2f})"}), 400
    import time; ref = f"JE-{time.strftime('%Y')}-{int(time.time()*1000)%100000:05d}"
    conn = get_db()
    cur = conn.execute(
        "INSERT INTO journal_entries (ref_number,entry_date,description,source_module,created_by) VALUES (?,?,?,?,?)",
        (ref, data["entry_date"], data["description"], data.get("source_module","manual"), current_user()["id"])
    )
    jid = cur.lastrowid
    for line in lines:
        conn.execute(
            "INSERT INTO journal_lines (entry_id,account_id,debit,credit,description) VALUES (?,?,?,?,?)",
            (jid, int(line["account_id"]), float(line.get("debit",0)), float(line.get("credit",0)), line.get("description",""))
        )
    conn.commit(); conn.close()
    log_audit(current_user()["id"], "journal_entry", "journal_entries", jid)
    return jsonify({"id": jid, "ref_number": ref}), 201

# =======================================================================
# FUEL SHOP ITEMS + FUEL LOANS + ACTIVE PUMPS COLOR FIX
# =======================================================================

@app.route("/fuel/loans")
def fuel_loans_page():
    user = current_user()
    if not user: return redirect(url_for("login_page"))
    if "fuel.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    today = datetime.utcnow().strftime("%Y-%m-%d")
    loans = conn.execute(
        """SELECT l.*, c.name AS customer_name, c.phone AS customer_phone,
               (l.principal - l.total_paid) AS balance,
               CASE WHEN l.due_date < ? AND l.status='active' THEN 1 ELSE 0 END AS is_overdue
           FROM sp_loans l JOIN sp_customers c ON c.id=l.customer_id
           WHERE l.loan_type='fuel' ORDER BY l.created_at DESC""", (today,)
    ).fetchall()
    fuel_customers = conn.execute(
        "SELECT id, name, phone FROM sp_customers WHERE customer_type='fuel_shop' AND is_active=1 ORDER BY name"
    ).fetchall()
    loan_id = request.args.get("loan_id", type=int)
    selected_loan, payments = None, []
    if loan_id:
        selected_loan = conn.execute(
            "SELECT l.*,c.name AS customer_name,(l.principal-l.total_paid) AS balance FROM sp_loans l JOIN sp_customers c ON c.id=l.customer_id WHERE l.id=?", (loan_id,)
        ).fetchone()
        payments = conn.execute("SELECT * FROM sp_loan_payments WHERE loan_id=? ORDER BY payment_date DESC", (loan_id,)).fetchall()
    can_create = "fuel.create" in get_user_permissions(user["id"])
    conn.close()
    return render_template("fuel_loans.html",
        loans=loans, fuel_customers=fuel_customers, loan_id=loan_id,
        selected_loan=selected_loan, payments=payments, can_create=can_create)


@app.route("/api/fuel/shop-items")
@require_permission("fuel.view")
def api_fuel_shop_items():
    conn = get_db()
    items = conn.execute(
        "SELECT * FROM sp_products WHERE available_in_fuel_shop=1 AND is_active=1 AND stock_qty>0 ORDER BY name"
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in items])


@app.route("/api/fuel/shop-sale", methods=["POST"])
@require_permission("fuel.create")
def api_fuel_shop_sale():
    """Sell non-fuel shop items from the fuel station."""
    data = request.get_json(force=True)
    items = data.get("items", [])
    if not items: return jsonify({"error": "No items"}), 400
    conn = get_db()
    import time
    ref = f"FSHOP-{time.strftime('%Y%m%d')}-{int(time.time()*1000)%9999:04d}"
    total = 0
    for item in items:
        pid = int(item["product_id"]); qty = float(item["qty"])
        prod = conn.execute("SELECT * FROM sp_products WHERE id=?", (pid,)).fetchone()
        if not prod or prod["stock_qty"] < qty:
            conn.close()
            return jsonify({"error": f"Insufficient stock for '{prod['name'] if prod else pid}'"}), 409
        price = float(item.get("unit_price", prod["sell_price"]))
        total += qty * price
        conn.execute("UPDATE sp_products SET stock_qty=stock_qty-? WHERE id=?", (qty, pid))
    # Record as a simple sale in sp_sales
    cust_id = data.get("customer_id") or None
    today = datetime.utcnow().strftime("%Y-%m-%d")
    cur = conn.execute(
        "INSERT INTO sp_sales (ref_number,customer_id,sale_date,payment_type,subtotal,total_amount,cash_paid,notes,created_by) VALUES (?,?,?,?,?,?,?,?,?)",
        (ref, cust_id, today, data.get("payment_type","cash"), total, total, total, "Fuel shop sale", current_user()["id"])
    )
    sale_id = cur.lastrowid
    for item in items:
        pid = int(item["product_id"]); qty = float(item["qty"])
        prod = conn.execute("SELECT sell_price FROM sp_products WHERE id=?", (pid,)).fetchone()
        price = float(item.get("unit_price", prod["sell_price"] if prod else 0))
        conn.execute(
            "INSERT INTO sp_sale_items (sale_id,product_id,qty,unit_price,line_total) VALUES (?,?,?,?,?)",
            (sale_id, pid, qty, price, qty*price)
        )
    conn.commit(); conn.close()
    return jsonify({"ok": True, "ref_number": ref, "total": total}), 201


# =======================================================================
# COMMUNICATION / EMAIL REPORTS
# =======================================================================

def _send_email(to_email, to_name, subject, body, conn=None):
    """Send email using company SMTP settings. Returns (success, error_msg)."""
    import smtplib
    from email.mime.multipart import MIMEMultipart
    from email.mime.text import MIMEText
    close_conn = conn is None
    if conn is None: conn = get_db()
    cfg = conn.execute("SELECT * FROM company_settings WHERE id=1").fetchone()
    if close_conn: conn.close()
    smtp_host = (cfg["smtp_host"] or "").strip() if cfg else ""
    smtp_port = int(cfg["smtp_port"] or 587) if cfg else 587
    smtp_user = (cfg["smtp_user"] or "").strip() if cfg else ""
    smtp_pass = (cfg["smtp_pass"] or "").strip() if cfg else ""
    from_addr = (cfg["smtp_from"] or smtp_user or "noreply@hamco.local").strip() if cfg else "noreply@hamco.local"
    if not smtp_host:
        print(f"[EMAIL] {to_email}: {subject}")
        return True, None
    try:
        msg = MIMEMultipart()
        msg["From"] = from_addr; msg["To"] = to_email; msg["Subject"] = subject
        msg.attach(MIMEText(body, "html"))
        with smtplib.SMTP(smtp_host, smtp_port, timeout=15) as s:
            s.ehlo(); s.starttls(); s.ehlo()
            if smtp_user and smtp_pass: s.login(smtp_user, smtp_pass)
            s.sendmail(from_addr, [to_email], msg.as_string())
        return True, None
    except Exception as e:
        return False, str(e)


@app.route("/communications")
def communications_page():
    user = current_user()
    if not user: return redirect(url_for("login_page"))
    if "admin.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    crm_customers = conn.execute("SELECT id, name, email FROM customers WHERE is_active=1 AND email IS NOT NULL AND email!='' ORDER BY name").fetchall()
    employees = conn.execute("SELECT id, full_name, email FROM employees WHERE status='active' AND email IS NOT NULL AND email!='' ORDER BY full_name").fetchall()
    recent_logs = conn.execute("SELECT * FROM email_logs ORDER BY created_at DESC LIMIT 30").fetchall()
    conn.close()
    return render_template("communications.html",
        crm_customers=crm_customers, employees=employees, recent_logs=recent_logs)


@app.route("/api/communications/send", methods=["POST"])
@require_permission("admin.edit")
def api_send_report_email():
    data = request.get_json(force=True)
    recipient_type = data.get("recipient_type")  # customer | employee | custom
    subject = data.get("subject", "Report from HAMCO")
    body    = data.get("body", "")
    ids     = data.get("ids", [])
    custom_emails = data.get("custom_emails", [])
    conn = get_db()
    cfg = conn.execute("SELECT company_name FROM company_settings WHERE id=1").fetchone()
    co_name = cfg["company_name"] if cfg else "HAMCO"

    recipients = []
    if recipient_type == "customer":
        for rid in ids:
            row = conn.execute("SELECT name, email FROM customers WHERE id=?", (rid,)).fetchone()
            if row and row["email"]: recipients.append((row["email"], row["name"]))
    elif recipient_type == "employee":
        for rid in ids:
            row = conn.execute("SELECT full_name, email FROM employees WHERE id=?", (rid,)).fetchone()
            if row and row["email"]: recipients.append((row["email"], row["full_name"]))
    elif recipient_type == "all_customers":
        for row in conn.execute("SELECT name, email FROM customers WHERE email IS NOT NULL AND email!='' AND is_active=1"):
            recipients.append((row["email"], row["name"]))
    elif recipient_type == "all_employees":
        for row in conn.execute("SELECT full_name, email FROM employees WHERE email IS NOT NULL AND email!='' AND status='active'"):
            recipients.append((row["email"], row["full_name"]))
    for em in custom_emails:
        recipients.append((em, em))

    sent, failed = 0, 0
    for email, name in recipients:
        # Personalise the email
        personalised_body = body.replace("{{name}}", name).replace("{{company}}", co_name)
        html_body = f"<html><body><p style='font-family:Arial,sans-serif;'>{personalised_body.replace(chr(10),'<br>')}</p><hr><p style='font-size:11px;color:#888;'>{co_name}</p></body></html>"
        ok, err = _send_email(email, name, subject, html_body, conn)
        conn.execute(
            "INSERT INTO email_logs (recipient_email,recipient_name,subject,status,error_msg,sent_by) VALUES (?,?,?,?,?,?)",
            (email, name, subject, "sent" if ok else "failed", err, current_user()["id"])
        )
        if ok: sent += 1
        else: failed += 1

    conn.commit(); conn.close()
    return jsonify({"ok": True, "sent": sent, "failed": failed}), 200


@app.route("/api/communications/customer-statement/<int:cust_id>", methods=["POST"])
@require_permission("customer.view")
def api_send_customer_statement(cust_id):
    conn = get_db()
    cust = conn.execute("SELECT * FROM customers WHERE id=?", (cust_id,)).fetchone()
    if not cust or not cust["email"]:
        conn.close(); return jsonify({"error": "Customer has no email address"}), 400
    ledger = conn.execute(
        "SELECT * FROM customer_ledger WHERE customer_id=? ORDER BY created_at DESC LIMIT 20", (cust_id,)
    ).fetchall()
    balance = sum(r["amount"] for r in ledger)
    cfg = conn.execute("SELECT * FROM company_settings WHERE id=1").fetchone()
    co = cfg["company_name"] if cfg else "HAMCO"
    rows = "".join(f"<tr><td>{r['created_at'][:10]}</td><td>{r['transaction_type'].title()}</td><td>${abs(r['amount']):.2f}</td><td>${r['balance_after']:.2f}</td></tr>" for r in ledger)
    body = f"""<html><body style='font-family:Arial,sans-serif;'>
    <h2>{co} — Customer Statement</h2>
    <p>Dear {cust['name']},<br>Please find your account statement below.</p>
    <table border='1' cellpadding='6' cellspacing='0' style='border-collapse:collapse;width:100%;'>
    <thead><tr style='background:#1e21e6;color:#fff;'><th>Date</th><th>Type</th><th>Amount</th><th>Balance</th></tr></thead>
    <tbody>{rows}</tbody></table>
    <p><strong>Outstanding Balance: ${balance:.2f}</strong></p>
    <p style='color:#888;font-size:11px;'>This is an automated statement from {co}.</p>
    </body></html>"""
    ok, err = _send_email(cust["email"], cust["name"], f"Account Statement — {co}", body, conn)
    conn.execute("INSERT INTO email_logs (recipient_email,recipient_name,subject,status,error_msg,sent_by) VALUES (?,?,?,?,?,?)",
        (cust["email"], cust["name"], f"Account Statement — {co}", "sent" if ok else "failed", err, current_user()["id"]))
    conn.commit(); conn.close()
    return jsonify({"ok": ok, "message": f"Statement sent to {cust['email']}" if ok else err}), (200 if ok else 500)


# =======================================================================
# FINANCE MODULE
# =======================================================================

@app.route("/finance")
def finance_overview_page():
    user = current_user()
    if not user: return redirect(url_for("login_page"))
    if "accounting.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    accounts = conn.execute(
        "SELECT ba.*, b.name AS bank_name FROM bank_accounts ba JOIN banks b ON b.id=ba.bank_id WHERE ba.is_active=1 ORDER BY ba.account_name"
    ).fetchall()
    total_balance = sum(a["current_balance"] for a in accounts)
    recent_txns = conn.execute(
        "SELECT bt.*, ba.account_name, b.name AS bank_name FROM bank_transactions bt "
        "JOIN bank_accounts ba ON ba.id=bt.bank_account_id "
        "JOIN banks b ON b.id=ba.bank_id ORDER BY bt.transaction_date DESC, bt.created_at DESC LIMIT 20"
    ).fetchall()
    banks = conn.execute("SELECT * FROM banks WHERE is_active=1 ORDER BY name").fetchall()
    payment_methods = conn.execute("SELECT * FROM payment_methods WHERE is_active=1 ORDER BY name").fetchall()
    can_create = "accounting.create" in get_user_permissions(user["id"])
    conn.close()
    return render_template("finance_overview.html",
        accounts=accounts, total_balance=total_balance, recent_txns=recent_txns,
        banks=banks, payment_methods=payment_methods, can_create=can_create)


@app.route("/api/finance/banks", methods=["POST"])
@require_permission("accounting.create")
def api_create_bank():
    data = request.get_json(force=True)
    if not data.get("name"): return jsonify({"error": "name required"}), 400
    conn = get_db()
    if conn.execute("SELECT id FROM banks WHERE name=?", (data["name"],)).fetchone():
        conn.close(); return jsonify({"error": "Bank already exists"}), 409
    cur = conn.execute(
        "INSERT INTO banks (name,swift_code,branch_address,contact) VALUES (?,?,?,?)",
        (data["name"], data.get("swift_code"), data.get("branch_address"), data.get("contact"))
    )
    bid = cur.lastrowid; conn.commit(); conn.close()
    return jsonify({"id": bid}), 201


@app.route("/api/finance/accounts", methods=["POST"])
@require_permission("accounting.create")
def api_create_bank_account():
    data = request.get_json(force=True)
    required = ["account_name","account_number","bank_id"]
    missing = [f for f in required if not data.get(f)]
    if missing: return jsonify({"error": f"missing: {missing}"}), 400
    conn = get_db()
    opening = float(data.get("opening_balance", 0))
    cur = conn.execute(
        "INSERT INTO bank_accounts (account_name,account_number,bank_id,currency,opening_balance,current_balance,account_type,branch_id) VALUES (?,?,?,?,?,?,?,?)",
        (data["account_name"], data["account_number"], data["bank_id"],
         data.get("currency","USD"), opening, opening,
         data.get("account_type","current"), data.get("branch_id"))
    )
    aid = cur.lastrowid; conn.commit(); conn.close()
    return jsonify({"id": aid}), 201


@app.route("/api/finance/transactions", methods=["POST"])
@require_permission("accounting.create")
def api_bank_transaction():
    data = request.get_json(force=True)
    required = ["bank_account_id","transaction_type","amount","transaction_date"]
    missing = [f for f in required if not data.get(f)]
    if missing: return jsonify({"error": f"missing: {missing}"}), 400
    amount = float(data["amount"])
    if amount <= 0: return jsonify({"error": "amount must be positive"}), 400
    conn = get_db()
    acc = conn.execute("SELECT * FROM bank_accounts WHERE id=?", (data["bank_account_id"],)).fetchone()
    if not acc: conn.close(); return jsonify({"error": "account not found"}), 404
    import time; ref = f"TXN-{time.strftime('%Y%m%d')}-{int(time.time()*1000)%9999:04d}"
    ttype = data["transaction_type"]
    # Deposits increase balance, withdrawals/fees decrease
    delta = amount if ttype in ("deposit","interest","transfer_in") else -amount
    new_balance = acc["current_balance"] + delta
    conn.execute(
        "INSERT INTO bank_transactions (ref_number,bank_account_id,transaction_type,amount,transaction_date,description,reference,balance_after,source_module,created_by) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (ref, data["bank_account_id"], ttype, amount, data["transaction_date"],
         data.get("description"), data.get("reference"), new_balance,
         data.get("source_module","manual"), current_user()["id"])
    )
    conn.execute("UPDATE bank_accounts SET current_balance=? WHERE id=?", (new_balance, data["bank_account_id"]))
    conn.commit(); conn.close()
    return jsonify({"ok": True, "ref_number": ref, "new_balance": new_balance}), 201


@app.route("/api/finance/payment-methods", methods=["POST"])
@require_permission("accounting.create")
def api_create_payment_method():
    data = request.get_json(force=True)
    if not data.get("name"): return jsonify({"error": "name required"}), 400
    conn = get_db()
    conn.execute(
        "INSERT OR IGNORE INTO payment_methods (name,method_type,bank_account_id) VALUES (?,?,?)",
        (data["name"], data.get("method_type","cash"), data.get("bank_account_id"))
    )
    conn.commit(); conn.close()
    return jsonify({"ok": True}), 201


# =======================================================================
# CONSTRUCTION MODULE
# =======================================================================

def _const_ref(conn, prefix):
    import time
    return f"{prefix}-{time.strftime('%Y')}-{int(time.time()*1000)%9999:04d}"

@app.route("/construction")
def construction_overview_page():
    user = current_user()
    if not user: return redirect(url_for("login_page"))
    if "construction.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    projects = conn.execute(
        "SELECT p.*, b.name AS branch_name, e.full_name AS pm_name "
        "FROM construction_projects p LEFT JOIN branches b ON b.id=p.branch_id "
        "LEFT JOIN employees e ON e.id=p.project_manager ORDER BY p.created_at DESC"
    ).fetchall()
    total_contract = sum(p["contract_value"] or 0 for p in projects)
    active_count   = sum(1 for p in projects if p["status"]=="active")
    contractors = conn.execute("SELECT * FROM construction_contractors WHERE is_active=1 ORDER BY name").fetchall()
    branches    = conn.execute("SELECT * FROM branches WHERE is_active=1 ORDER BY name").fetchall()
    employees   = conn.execute("SELECT id, full_name FROM employees WHERE status='active' ORDER BY full_name").fetchall()
    can_create  = "construction.create" in get_user_permissions(user["id"])
    conn.close()
    return render_template("construction_overview.html",
        projects=projects, total_contract=total_contract, active_count=active_count,
        contractors=contractors, branches=branches, employees=employees, can_create=can_create)


@app.route("/construction/<int:proj_id>")
def construction_project_page(proj_id):
    user = current_user()
    if not user: return redirect(url_for("login_page"))
    if "construction.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    proj = conn.execute(
        "SELECT p.*, b.name AS branch_name, e.full_name AS pm_name "
        "FROM construction_projects p LEFT JOIN branches b ON b.id=p.branch_id "
        "LEFT JOIN employees e ON e.id=p.project_manager WHERE p.id=?", (proj_id,)
    ).fetchone()
    if not proj: conn.close(); return "Not found", 404
    boq = conn.execute("SELECT * FROM construction_boq WHERE project_id=? ORDER BY item_no", (proj_id,)).fetchall()
    activities = conn.execute("SELECT * FROM construction_activities WHERE project_id=? ORDER BY activity_date DESC LIMIT 20", (proj_id,)).fetchall()
    mat_requests = conn.execute("SELECT * FROM construction_material_requests WHERE project_id=? ORDER BY created_at DESC", (proj_id,)).fetchall()
    contractors  = conn.execute(
        "SELECT ca.*, c.name AS contractor_name FROM construction_contractor_assignments ca "
        "JOIN construction_contractors c ON c.id=ca.contractor_id WHERE ca.project_id=?", (proj_id,)
    ).fetchall()
    all_contractors = conn.execute("SELECT * FROM construction_contractors WHERE is_active=1 ORDER BY name").fetchall()
    boq_total = sum((b["total_amount"] or 0) for b in boq)
    can_create = "construction.create" in get_user_permissions(user["id"])
    can_edit   = "construction.edit"   in get_user_permissions(user["id"])
    conn.close()
    return render_template("construction_project.html",
        proj=proj, boq=boq, activities=activities, mat_requests=mat_requests,
        contractors=contractors, all_contractors=all_contractors,
        boq_total=boq_total, can_create=can_create, can_edit=can_edit)


@app.route("/api/construction/projects", methods=["POST"])
@require_permission("construction.create")
def api_create_project():
    data = request.get_json(force=True)
    if not data.get("name"): return jsonify({"error": "name required"}), 400
    conn = get_db()
    code = _const_ref(conn, "PROJ")
    cur  = conn.execute(
        "INSERT INTO construction_projects (project_code,name,client,location,branch_id,start_date,end_date,contract_value,budget,status,project_manager,notes,created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (code, data["name"], data.get("client"), data.get("location"), data.get("branch_id"),
         data.get("start_date"), data.get("end_date"), float(data.get("contract_value",0)),
         float(data.get("budget",0)), "planning", data.get("project_manager"), data.get("notes"), current_user()["id"])
    )
    pid = cur.lastrowid; conn.commit(); conn.close()
    return jsonify({"id": pid, "project_code": code}), 201


@app.route("/api/construction/projects/<int:pid>", methods=["PUT"])
@require_permission("construction.edit")
def api_update_project(pid):
    data = request.get_json(force=True)
    fields = ["name","client","location","status","progress_pct","start_date","end_date","contract_value","budget","notes","project_manager"]
    conn = get_db()
    sets, vals = [], []
    for f in fields:
        if f in data: sets.append(f"{f}=?"); vals.append(data[f])
    if sets: conn.execute(f"UPDATE construction_projects SET {','.join(sets)} WHERE id=?", vals+[pid])
    conn.commit(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/construction/activities", methods=["POST"])
@require_permission("construction.create")
def api_log_site_activity():
    data = request.get_json(force=True)
    if not data.get("project_id") or not data.get("activity_date") or not data.get("activity_type"):
        return jsonify({"error": "project_id, activity_date and activity_type required"}), 400
    conn = get_db()
    conn.execute(
        "INSERT INTO construction_activities (project_id,activity_date,activity_type,description,workers_count,progress_update,weather,issues,reported_by) VALUES (?,?,?,?,?,?,?,?,?)",
        (data["project_id"], data["activity_date"], data["activity_type"], data.get("description",""),
         int(data.get("workers_count",0)), data.get("progress_update"), data.get("weather"), data.get("issues"), current_user()["id"])
    )
    if data.get("progress_update") is not None:
        conn.execute("UPDATE construction_projects SET progress_pct=? WHERE id=?", (data["progress_update"], data["project_id"]))
    conn.commit(); conn.close()
    return jsonify({"ok": True}), 201


@app.route("/api/construction/material-requests", methods=["POST"])
@require_permission("construction.create")
def api_create_material_request():
    data = request.get_json(force=True)
    if not data.get("project_id"): return jsonify({"error": "project_id required"}), 400
    conn = get_db()
    ref = _const_ref(conn, "MR")
    cur = conn.execute(
        "INSERT INTO construction_material_requests (ref_number,project_id,request_date,required_date,notes,status,requested_by) VALUES (?,?,?,?,?,?,?)",
        (ref, data["project_id"], data.get("request_date", datetime.utcnow().strftime("%Y-%m-%d")),
         data.get("required_date"), data.get("notes"), "pending", current_user()["id"])
    )
    rid = cur.lastrowid
    for item in data.get("items",[]):
        conn.execute(
            "INSERT INTO construction_material_request_items (request_id,description,qty,unit,notes) VALUES (?,?,?,?,?)",
            (rid, item.get("description",""), float(item.get("qty",1)), item.get("unit","pcs"), item.get("notes"))
        )
    conn.commit(); conn.close()
    return jsonify({"id": rid, "ref_number": ref}), 201


# =======================================================================
# ALUMINUM PRODUCTION MODULE
# =======================================================================

@app.route("/production")
def production_overview_page():
    user = current_user()
    if not user: return redirect(url_for("login_page"))
    if "production.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    orders = conn.execute("SELECT * FROM production_orders ORDER BY created_at DESC").fetchall()
    in_production = sum(1 for o in orders if o["status"]=="in_production")
    pending = sum(1 for o in orders if o["status"]=="pending")
    total_value = sum((o["total_cost"] or 0) for o in orders if o["status"]!="cancelled")
    can_create = "production.create" in get_user_permissions(user["id"])
    can_edit   = "production.edit"   in get_user_permissions(user["id"])
    conn.close()
    return render_template("production_overview.html",
        orders=orders, in_production=in_production, pending=pending,
        total_value=total_value, can_create=can_create, can_edit=can_edit)


@app.route("/api/production/orders", methods=["POST"])
@require_permission("production.create")
def api_create_production_order():
    data = request.get_json(force=True)
    if not data.get("product_name"): return jsonify({"error": "product_name required"}), 400
    conn = get_db()
    import time; ref = f"PROD-{time.strftime('%Y')}-{int(time.time()*1000)%9999:04d}"
    qty = float(data.get("quantity",1)); unit_cost = float(data.get("unit_cost",0))
    cur = conn.execute(
        "INSERT INTO production_orders (ref_number,product_name,product_type,quantity,unit,client,order_date,due_date,status,unit_cost,total_cost,notes,created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (ref, data["product_name"], data.get("product_type"), qty, data.get("unit","pcs"),
         data.get("client"), data.get("order_date", datetime.utcnow().strftime("%Y-%m-%d")),
         data.get("due_date"), "pending", unit_cost, qty*unit_cost, data.get("notes"), current_user()["id"])
    )
    oid = cur.lastrowid; conn.commit(); conn.close()
    return jsonify({"id": oid, "ref_number": ref}), 201


@app.route("/api/production/orders/<int:oid>", methods=["PUT"])
@require_permission("production.edit")
def api_update_production_order(oid):
    data = request.get_json(force=True)
    fields = ["product_name","product_type","quantity","client","due_date","status","unit_cost","total_cost","notes"]
    conn = get_db()
    sets, vals = [], []
    for f in fields:
        if f in data: sets.append(f"{f}=?"); vals.append(data[f])
    if sets: conn.execute(f"UPDATE production_orders SET {','.join(sets)} WHERE id=?", vals+[oid])
    conn.commit(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/production/orders/<int:oid>/materials", methods=["POST"])
@require_permission("production.create")
def api_log_material_usage(oid):
    data = request.get_json(force=True)
    if not data.get("material_name"): return jsonify({"error": "material_name required"}), 400
    qty = float(data.get("qty_used",0)); unit_cost = float(data.get("unit_cost",0))
    conn = get_db()
    conn.execute(
        "INSERT INTO production_material_usage (order_id,material_name,unit,qty_used,unit_cost,line_cost) VALUES (?,?,?,?,?,?)",
        (oid, data["material_name"], data.get("unit","kg"), qty, unit_cost, qty*unit_cost)
    )
    # Update order total cost
    total_mat = conn.execute("SELECT COALESCE(SUM(line_cost),0) AS t FROM production_material_usage WHERE order_id=?", (oid,)).fetchone()["t"]
    conn.execute("UPDATE production_orders SET total_cost=unit_cost*quantity+? WHERE id=?", (total_mat, oid))
    conn.commit(); conn.close()
    return jsonify({"ok": True}), 201


# =======================================================================
# WELDING MODULE
# =======================================================================

@app.route("/welding")
def welding_overview_page():
    user = current_user()
    if not user: return redirect(url_for("login_page"))
    if "welding.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    orders = conn.execute(
        "SELECT wo.*, e.full_name AS assigned_name FROM welding_work_orders wo "
        "LEFT JOIN employees e ON e.id=wo.assigned_to ORDER BY wo.created_at DESC"
    ).fetchall()
    in_progress = sum(1 for o in orders if o["status"]=="in_progress")
    pending     = sum(1 for o in orders if o["status"]=="pending")
    total_rev   = sum((o["total_cost"] or 0) for o in orders if o["status"] in ("completed","invoiced"))
    employees   = conn.execute("SELECT id, full_name FROM employees WHERE status='active' ORDER BY full_name").fetchall()
    can_create  = "welding.create" in get_user_permissions(user["id"])
    can_edit    = "welding.edit"   in get_user_permissions(user["id"])
    conn.close()
    return render_template("welding_overview.html",
        orders=orders, in_progress=in_progress, pending=pending,
        total_rev=total_rev, employees=employees, can_create=can_create, can_edit=can_edit)


@app.route("/api/welding/orders", methods=["POST"])
@require_permission("welding.create")
def api_create_welding_order():
    data = request.get_json(force=True)
    if not data.get("description"): return jsonify({"error": "description required"}), 400
    conn = get_db()
    import time; ref = f"WO-{time.strftime('%Y')}-{int(time.time()*1000)%9999:04d}"
    est_h = float(data.get("estimated_hours",0)); lab = float(data.get("labour_cost",0)); mat = float(data.get("material_cost",0))
    cur = conn.execute(
        "INSERT INTO welding_work_orders (ref_number,client,description,work_type,order_date,due_date,status,estimated_hours,labour_cost,material_cost,total_cost,assigned_to,notes,created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (ref, data.get("client"), data["description"], data.get("work_type","general"),
         data.get("order_date", datetime.utcnow().strftime("%Y-%m-%d")), data.get("due_date"),
         "pending", est_h, lab, mat, lab+mat, data.get("assigned_to"), data.get("notes"), current_user()["id"])
    )
    oid = cur.lastrowid; conn.commit(); conn.close()
    return jsonify({"id": oid, "ref_number": ref}), 201


@app.route("/api/welding/orders/<int:oid>", methods=["PUT"])
@require_permission("welding.edit")
def api_update_welding_order(oid):
    data = request.get_json(force=True)
    fields = ["client","description","work_type","due_date","status","actual_hours","labour_cost","material_cost","total_cost","assigned_to","notes"]
    conn = get_db()
    sets, vals = [], []
    for f in fields:
        if f in data: sets.append(f"{f}=?"); vals.append(data[f])
    if sets: conn.execute(f"UPDATE welding_work_orders SET {','.join(sets)} WHERE id=?", vals+[oid])
    conn.commit(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/welding/orders/<int:oid>/costs", methods=["POST"])
@require_permission("welding.create")
def api_add_welding_cost(oid):
    data = request.get_json(force=True)
    if not data.get("cost_type") or not data.get("description"):
        return jsonify({"error": "cost_type and description required"}), 400
    qty = float(data.get("qty",1)); unit_cost = float(data.get("unit_cost",0))
    conn = get_db()
    conn.execute(
        "INSERT INTO welding_job_costs (work_order_id,cost_type,description,qty,unit_cost,total) VALUES (?,?,?,?,?,?)",
        (oid, data["cost_type"], data["description"], qty, unit_cost, qty*unit_cost)
    )
    totals = conn.execute("SELECT COALESCE(SUM(total),0) AS t FROM welding_job_costs WHERE work_order_id=?", (oid,)).fetchone()["t"]
    conn.execute("UPDATE welding_work_orders SET total_cost=? WHERE id=?", (totals, oid))
    conn.commit(); conn.close()
    return jsonify({"ok": True}), 201

# =======================================================================
# NEW FEATURES: Transfer Approval, QR Attendance, Construction Loans,
#               Site Engineering, Payment Types
# =======================================================================

import secrets as _secrets

def _gen_qr_svg(data_str, size=200):
    """
    Generate a Code128 barcode SVG for the employee token.
    Scannable with any USB barcode scanner.
    The SVG is returned as a string for embedding in HTML/email.
    """
    C128_CHARS = ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~'
    C128_PAT = ['11011001100','11001101100','11001100110','10010011000','10010001100','10001001100',
                '10011001000','10011000100','10001100100','11001001000','11001000100','11000100100',
                '10110011100','10011011100','10011001110','10111001100','10011101100','10011100110',
                '11001110010','11001011100','11001001110','11011100100','11001110100','11101101110',
                '11101001100','11100101100','11100100110','11101100100','11100110100','11100110010',
                '11011011000','11011000110','11000110110','10100011000','10001011000','10001000110',
                '10110001000','10001101000','10011101000','10000101100','10000100110','10110000100',
                '10000110100','10000110010','11000010010','11001010000','11110111010','11000010100',
                '10001111010','10100111100','10010111100','10010011110','10111100100','10011110100',
                '10011110010','11110100100','11110010100','11110010010','11011110100','11011110010',
                '11110110100','11110110010','11011010000','11011001000','11001011000','11001001100']
    bars = '11010010000'
    check = 104
    for i, ch in enumerate(data_str):
        idx = C128_CHARS.find(ch)
        if idx < 0: idx = 0
        check += (idx + 32) * (i + 1)
        bars += C128_PAT[idx] if idx < len(C128_PAT) else C128_PAT[0]
    bars += C128_PAT[check % 103] if (check % 103) < len(C128_PAT) else C128_PAT[0]
    bars += '1100011101011'
    W = len(bars) * 2 + 20
    rects = ''.join(
        f'<rect x="{10+i*2}" y="10" width="1.8" height="60" fill="#000"/>'
        for i, b in enumerate(bars) if b == '1'
    )
    return f'''<svg width="{W}" height="80" xmlns="http://www.w3.org/2000/svg">
      <rect width="{W}" height="80" fill="white"/>
      {rects}
      <text x="{W//2}" y="78" font-family="monospace" font-size="9" text-anchor="middle" fill="#000">{data_str}</text>
    </svg>'''


# ── Transfer Approval ──

@app.route("/api/warehouse/transfers/<int:tid>/approve", methods=["POST"])
@require_permission("warehouse.approve")
def api_approve_transfer(tid):
    conn = get_db()
    transfer = conn.execute("SELECT * FROM stock_transfers WHERE id=?", (tid,)).fetchone()
    if not transfer:
        conn.close(); return jsonify({"error": "Transfer not found"}), 404
    if transfer["status"] != "pending":
        conn.close(); return jsonify({"error": f"Transfer is already {transfer['status']}"}), 409

    lines = conn.execute("SELECT * FROM stock_transfer_lines WHERE transfer_id=?", (tid,)).fetchall()
    # Stock check before committing
    for line in lines:
        pid = line["product_id"]; qty = line["qty_requested"]
        avail = conn.execute(
            "SELECT COALESCE(qty,0) AS q FROM stock WHERE product_id=? AND warehouse_id=?",
            (pid, transfer["from_warehouse_id"])
        ).fetchone()
        if not avail or avail["q"] < qty:
            pname = conn.execute("SELECT name FROM products WHERE id=?", (pid,)).fetchone()["name"]
            conn.close()
            return jsonify({"error": f"Insufficient stock for '{pname}': {avail['q'] if avail else 0} available"}), 409

    for line in lines:
        pid = line["product_id"]; qty = line["qty_requested"]
        conn.execute("UPDATE stock SET qty=qty-? WHERE product_id=? AND warehouse_id=?",
                     (qty, pid, transfer["from_warehouse_id"]))
        conn.execute(
            "INSERT INTO stock (product_id,warehouse_id,qty) VALUES (?,?,?) ON CONFLICT(product_id,warehouse_id) DO UPDATE SET qty=qty+?",
            (pid, transfer["to_warehouse_id"], qty, qty)
        )
        _check_alerts(conn, pid, transfer["from_warehouse_id"])

    try:
        conn.execute(
            "UPDATE stock_transfers SET status='completed', approved_by=? WHERE id=?",
            (current_user()["id"], tid)
        )
    except Exception:
        conn.execute("UPDATE stock_transfers SET status='completed' WHERE id=?", (tid,))

    conn.commit(); conn.close()
    log_audit(current_user()["id"], "approve_transfer", "stock_transfer", tid)
    return jsonify({"ok": True, "message": "Transfer approved. Stock moved."})


@app.route("/api/warehouse/transfers/<int:tid>/deny", methods=["POST"])
@require_permission("warehouse.approve")
def api_deny_transfer(tid):
    data = request.get_json(force=True, silent=True) or {}
    conn = get_db()
    transfer = conn.execute("SELECT * FROM stock_transfers WHERE id=?", (tid,)).fetchone()
    if not transfer:
        conn.close(); return jsonify({"error": "Transfer not found"}), 404
    if transfer["status"] != "pending":
        conn.close(); return jsonify({"error": f"Transfer is already {transfer['status']}"}), 409
    try:
        conn.execute(
            "UPDATE stock_transfers SET status='cancelled', deny_reason=? WHERE id=?",
            (data.get("reason","Denied by warehouse"), tid)
        )
    except Exception:
        conn.execute("UPDATE stock_transfers SET status='cancelled' WHERE id=?", (tid,))
    conn.commit(); conn.close()
    log_audit(current_user()["id"], "deny_transfer", "stock_transfer", tid)
    return jsonify({"ok": True, "message": "Transfer denied."})


# ── Warehouse Category Management ──

@app.route("/api/warehouse/categories", methods=["POST"])
@require_permission("warehouse.create")
def api_create_category():
    data = request.get_json(force=True)
    if not data.get("name"): return jsonify({"error": "name required"}), 400
    conn = get_db()
    if conn.execute("SELECT id FROM product_categories WHERE name=?", (data["name"],)).fetchone():
        conn.close(); return jsonify({"error": "Category already exists"}), 409
    cur = conn.execute("INSERT INTO product_categories (name) VALUES (?)", (data["name"],))
    cid = cur.lastrowid; conn.commit(); conn.close()
    return jsonify({"id": cid, "name": data["name"]}), 201


@app.route("/api/warehouse/categories")
@require_permission("warehouse.view")
def api_list_categories():
    conn = get_db()
    cats = [dict(r) for r in conn.execute("SELECT * FROM product_categories ORDER BY name").fetchall()]
    conn.close()
    return jsonify(cats)


# ── QR / Barcode Attendance ──

@app.route("/hr/attendance/badge/<int:emp_id>")
def hr_attendance_badge(emp_id):
    """Serve employee barcode badge page (printable + email-friendly)."""
    user = current_user()
    if not user: return redirect(url_for("login_page"))
    if "hr.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    emp = conn.execute("SELECT * FROM employees WHERE id=?", (emp_id,)).fetchone()
    tok = conn.execute("SELECT token FROM employee_attendance_tokens WHERE employee_id=?", (emp_id,)).fetchone()
    if not emp:
        conn.close(); return "Employee not found", 404
    if not tok:
        # Generate token on demand
        token = f"EMP{emp_id:04d}-{_secrets.token_hex(4).upper()}"
        conn.execute("INSERT OR IGNORE INTO employee_attendance_tokens (employee_id, token) VALUES (?,?)", (emp_id, token))
        conn.commit()
        tok = {"token": token}
    token = tok["token"]
    barcode_svg = _gen_qr_svg(token)
    conn.close()
    return render_template("hr_badge.html", emp=emp, token=token, barcode_svg=barcode_svg)


@app.route("/api/hr/attendance/scan", methods=["POST"])
@require_permission("hr.create")
def api_scan_attendance():
    """Mark attendance by scanning employee barcode token."""
    data = request.get_json(force=True)
    token = (data.get("token") or "").strip().upper()
    if not token: return jsonify({"error": "token required"}), 400
    conn = get_db()
    tok_row = conn.execute(
        "SELECT at.employee_id, e.full_name, e.job_title FROM employee_attendance_tokens at "
        "JOIN employees e ON e.id=at.employee_id WHERE at.token=?", (token,)
    ).fetchone()
    if not tok_row:
        conn.close(); return jsonify({"error": "Unknown barcode — employee not found"}), 404
    eid = tok_row["employee_id"]
    today = datetime.utcnow().strftime("%Y-%m-%d")
    now_time = datetime.utcnow().strftime("%H:%M")
    existing = conn.execute("SELECT * FROM attendance WHERE employee_id=? AND work_date=?", (eid, today)).fetchone()
    if existing:
        if not existing["check_out"]:
            # Clock out
            hours = None
            try:
                ci = datetime.strptime(existing["check_in"], "%H:%M")
                co = datetime.strptime(now_time, "%H:%M")
                hours = round((co-ci).seconds/3600, 2)
            except Exception:
                pass
            conn.execute(
                "UPDATE attendance SET check_out=?, hours_worked=? WHERE employee_id=? AND work_date=?",
                (now_time, hours, eid, today)
            )
            msg = f"Clock-out recorded for {tok_row['full_name']} at {now_time}"
        else:
            conn.close()
            return jsonify({"ok": True, "message": f"{tok_row['full_name']} already clocked in and out today.",
                           "employee_name": tok_row["full_name"]}), 200
    else:
        conn.execute(
            "INSERT INTO attendance (employee_id, work_date, check_in, status, recorded_by) VALUES (?,?,?,?,?)",
            (eid, today, now_time, "present", current_user()["id"])
        )
        msg = f"Clock-in recorded for {tok_row['full_name']} at {now_time}"
    conn.commit(); conn.close()
    return jsonify({"ok": True, "message": msg, "employee_name": tok_row["full_name"],
                    "time": now_time, "employee_id": eid})


@app.route("/hr/attendance/scanner")
def hr_attendance_scanner():
    """QR/Barcode scanner page for HR."""
    user = current_user()
    if not user: return redirect(url_for("login_page"))
    if "hr.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    return render_template("hr_scanner.html")


@app.route("/api/hr/attendance/send-badge/<int:emp_id>", methods=["POST"])
@require_permission("hr.create")
def api_send_badge_email(emp_id):
    """Send employee their attendance badge with barcode via email."""
    conn = get_db()
    emp = conn.execute("SELECT * FROM employees WHERE id=?", (emp_id,)).fetchone()
    if not emp: conn.close(); return jsonify({"error": "Employee not found"}), 404
    if not emp["email"]: conn.close(); return jsonify({"error": "Employee has no email address"}), 400
    tok = conn.execute("SELECT token FROM employee_attendance_tokens WHERE employee_id=?", (emp_id,)).fetchone()
    if not tok:
        token = f"EMP{emp_id:04d}-{_secrets.token_hex(4).upper()}"
        conn.execute("INSERT OR IGNORE INTO employee_attendance_tokens (employee_id, token) VALUES (?,?)", (emp_id, token))
        conn.commit()
    else:
        token = tok["token"]
    cfg = conn.execute("SELECT * FROM company_settings WHERE id=1").fetchone()
    co = cfg["company_name"] if cfg else "HAMCO"
    barcode_svg = _gen_qr_svg(token)
    body = f"""<html><body style='font-family:Arial,sans-serif;max-width:600px;margin:auto;'>
    <div style='background:#0f2540;padding:20px;color:white;text-align:center;'>
      <h2>{co} — Staff Registration</h2></div>
    <div style='padding:24px;'>
      <p>Dear <strong>{emp['full_name']}</strong>,</p>
      <p>Welcome to {co}! Your employee registration is complete.</p>
      <table style='width:100%;border-collapse:collapse;margin:16px 0;'>
        <tr><td style='padding:6px;color:#666;'>Employee Number:</td><td style='font-weight:bold;'>{emp['employee_number']}</td></tr>
        <tr><td style='padding:6px;color:#666;'>Job Title:</td><td>{emp['job_title']}</td></tr>
        <tr><td style='padding:6px;color:#666;'>Department:</td><td>{emp['department'] or '—'}</td></tr>
        <tr><td style='padding:6px;color:#666;'>Date Joined:</td><td>{emp['date_joined'] or '—'}</td></tr>
      </table>
      <p><strong>Your Attendance Barcode</strong> — show this at the scanner when clocking in/out:</p>
      <div style='text-align:center;margin:20px 0;background:#f5f5f5;padding:20px;border-radius:8px;'>
        {barcode_svg}
      </div>
      <p style='color:#666;font-size:12px;'>Keep this barcode safe. Do not share it with others.</p>
    </div>
    <div style='background:#f0f0f0;padding:12px;text-align:center;font-size:11px;color:#888;'>
      {co} — Human Resources
    </div>
    </body></html>"""
    ok, err = _send_email(emp["email"], emp["full_name"], f"Welcome to {co} — Your Employee Badge", body, conn)
    conn.execute("INSERT INTO email_logs (recipient_email,recipient_name,subject,status,error_msg,sent_by) VALUES (?,?,?,?,?,?)",
        (emp["email"], emp["full_name"], f"Welcome to {co} — Badge", "sent" if ok else "failed", err, current_user()["id"]))
    conn.commit(); conn.close()
    return jsonify({"ok": ok, "message": f"Badge sent to {emp['email']}" if ok else err}), (200 if ok else 500)


# ── Construction Loans ──

@app.route("/construction/<int:proj_id>/loans")
def construction_loans_page(proj_id):
    user = current_user()
    if not user: return redirect(url_for("login_page"))
    if "construction.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    proj = conn.execute("SELECT * FROM construction_projects WHERE id=?", (proj_id,)).fetchone()
    if not proj: conn.close(); return "Not found", 404
    today = datetime.utcnow().strftime("%Y-%m-%d")
    loans = conn.execute(
        """SELECT l.*, (l.principal - l.total_paid) AS balance,
               CASE WHEN l.due_date < ? AND l.status='active' THEN 1 ELSE 0 END AS is_overdue
           FROM construction_loans l WHERE l.project_id=? ORDER BY l.created_at DESC""",
        (today, proj_id)
    ).fetchall()
    loan_id = request.args.get("loan_id", type=int)
    selected_loan, payments = None, []
    if loan_id:
        selected_loan = conn.execute(
            "SELECT *, (principal-total_paid) AS balance FROM construction_loans WHERE id=?", (loan_id,)
        ).fetchone()
        payments = conn.execute("SELECT * FROM construction_loan_payments WHERE loan_id=? ORDER BY payment_date DESC", (loan_id,)).fetchall()
    can_create = "construction.create" in get_user_permissions(user["id"])
    conn.close()
    return render_template("construction_loans.html",
        proj=proj, loans=loans, loan_id=loan_id, selected_loan=selected_loan,
        payments=payments, can_create=can_create)


@app.route("/api/construction/<int:proj_id>/loans", methods=["POST"])
@require_permission("construction.create")
def api_create_construction_loan(proj_id):
    data = request.get_json(force=True)
    if not data.get("loaner_name") or not data.get("principal"):
        return jsonify({"error": "loaner_name and principal required"}), 400
    conn = get_db()
    import time; ref = f"CL-{time.strftime('%Y')}-{int(time.time()*1000)%9999:04d}"
    cur = conn.execute(
        "INSERT INTO construction_loans (ref_number,project_id,loaner_name,loaner_email,loaner_phone,principal,interest_rate,start_date,due_date,notes,created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (ref, proj_id, data["loaner_name"], data.get("loaner_email"), data.get("loaner_phone"),
         float(data["principal"]), float(data.get("interest_rate",0)),
         data.get("start_date", datetime.utcnow().strftime("%Y-%m-%d")),
         data.get("due_date"), data.get("notes"), current_user()["id"])
    )
    lid = cur.lastrowid; conn.commit(); conn.close()
    return jsonify({"id": lid, "ref_number": ref}), 201


@app.route("/api/construction/loans/<int:loan_id>/payment", methods=["POST"])
@require_permission("construction.create")
def api_construction_loan_payment(loan_id):
    data = request.get_json(force=True)
    amount = float(data.get("amount", 0))
    if amount <= 0: return jsonify({"error": "amount > 0 required"}), 400
    conn = get_db()
    loan = conn.execute("SELECT * FROM construction_loans WHERE id=?", (loan_id,)).fetchone()
    if not loan: conn.close(); return jsonify({"error": "loan not found"}), 404
    new_paid = (loan["total_paid"] or 0) + amount
    status = "paid" if new_paid >= loan["principal"] else "active"
    conn.execute("UPDATE construction_loans SET total_paid=?, status=? WHERE id=?", (new_paid, status, loan_id))
    conn.execute(
        "INSERT INTO construction_loan_payments (loan_id,payment_date,amount,notes,created_by) VALUES (?,?,?,?,?)",
        (loan_id, data.get("payment_date", datetime.utcnow().strftime("%Y-%m-%d")),
         amount, data.get("notes"), current_user()["id"])
    )
    conn.commit(); conn.close()
    return jsonify({"ok": True, "status": status, "balance": max(0, loan["principal"]-new_paid)}), 201


@app.route("/api/construction/loans/<int:loan_id>/send-reminder", methods=["POST"])
@require_permission("construction.create")
def api_send_loan_reminder(loan_id):
    conn = get_db()
    loan = conn.execute(
        "SELECT l.*, p.name AS project_name FROM construction_loans l "
        "JOIN construction_projects p ON p.id=l.project_id WHERE l.id=?", (loan_id,)
    ).fetchone()
    if not loan: conn.close(); return jsonify({"error": "Loan not found"}), 404
    if not loan["loaner_email"]: conn.close(); return jsonify({"error": "Loaner has no email address"}), 400
    cfg = conn.execute("SELECT company_name FROM company_settings WHERE id=1").fetchone()
    co = cfg["company_name"] if cfg else "HAMCO"
    balance = (loan["principal"] or 0) - (loan["total_paid"] or 0)
    body = f"""<html><body style='font-family:Arial,sans-serif;'>
    <h2 style='color:#0f2540;'>{co} — Loan Payment Reminder</h2>
    <p>Dear <strong>{loan['loaner_name']}</strong>,</p>
    <p>This is a friendly reminder regarding your loan for project <strong>{loan['project_name']}</strong>.</p>
    <table style='border-collapse:collapse;width:100%;margin:16px 0;'>
      <tr style='background:#f0f0f0;'><td style='padding:8px;font-weight:bold;'>Loan Reference</td><td style='padding:8px;'>{loan['ref_number']}</td></tr>
      <tr><td style='padding:8px;font-weight:bold;'>Principal</td><td style='padding:8px;'>${loan['principal']:.2f}</td></tr>
      <tr><td style='padding:8px;font-weight:bold;'>Total Paid</td><td style='padding:8px;'>${loan['total_paid'] or 0:.2f}</td></tr>
      <tr style='background:#fff0f0;'><td style='padding:8px;font-weight:bold;color:#c53030;'>Outstanding Balance</td><td style='padding:8px;font-size:18px;font-weight:bold;color:#c53030;'>${balance:.2f}</td></tr>
      <tr><td style='padding:8px;font-weight:bold;'>Due Date</td><td style='padding:8px;'>{loan['due_date'] or 'Not set'}</td></tr>
    </table>
    <p>Please arrange payment at your earliest convenience. Contact us for any queries.</p>
    <p>Regards,<br><strong>{co}</strong></p>
    </body></html>"""
    ok, err = _send_email(loan["loaner_email"], loan["loaner_name"], f"Payment Reminder — {loan['ref_number']} — {co}", body, conn)
    conn.execute("INSERT INTO email_logs (recipient_email,recipient_name,subject,status,error_msg,sent_by) VALUES (?,?,?,?,?,?)",
        (loan["loaner_email"], loan["loaner_name"], f"Payment Reminder — {loan['ref_number']}", "sent" if ok else "failed", err, current_user()["id"]))
    conn.commit(); conn.close()
    return jsonify({"ok": ok, "message": f"Reminder sent to {loan['loaner_email']}" if ok else err}), (200 if ok else 500)


# ── Site Engineering Module ──

@app.route("/site-engineering")
def site_engineering_page():
    user = current_user()
    if not user: return redirect(url_for("login_page"))
    if "construction.view" not in get_user_permissions(user["id"]):
        return render_template("forbidden.html"), 403
    conn = get_db()
    today = datetime.utcnow().strftime("%Y-%m-%d")
    inspections = conn.execute(
        """SELECT i.*, p.name AS project_name, e.full_name AS inspector_name
           FROM site_inspections i
           LEFT JOIN construction_projects p ON p.id=i.project_id
           LEFT JOIN employees e ON e.id=i.inspector_id
           ORDER BY i.inspection_date DESC""",
    ).fetchall()
    ncrs = conn.execute(
        """SELECT n.*, p.name AS project_name, e.full_name AS raised_by_name
           FROM site_ncr n
           LEFT JOIN construction_projects p ON p.id=n.project_id
           LEFT JOIN employees e ON e.id=n.raised_by
           ORDER BY n.issue_date DESC""",
    ).fetchall()
    specs = conn.execute(
        "SELECT s.*, p.name AS project_name FROM site_specifications s "
        "LEFT JOIN construction_projects p ON p.id=s.project_id ORDER BY s.issue_date DESC"
    ).fetchall()
    projects = conn.execute("SELECT id, name, project_code FROM construction_projects WHERE status='active' ORDER BY name").fetchall()
    employees = conn.execute("SELECT id, full_name FROM employees WHERE status='active' ORDER BY full_name").fetchall()
    open_inspections = sum(1 for i in inspections if i["status"]=="open")
    action_required  = sum(1 for i in inspections if i["status"]=="action_required")
    open_ncrs        = sum(1 for n in ncrs if n["status"]!="closed")
    can_create = "construction.create" in get_user_permissions(user["id"])
    conn.close()
    return render_template("site_engineering.html",
        inspections=inspections, ncrs=ncrs, specs=specs, projects=projects,
        employees=employees, open_inspections=open_inspections,
        action_required=action_required, open_ncrs=open_ncrs, can_create=can_create)


@app.route("/api/site/inspections", methods=["POST"])
@require_permission("construction.create")
def api_create_inspection():
    data = request.get_json(force=True)
    if not data.get("site_name") or not data.get("inspection_date"):
        return jsonify({"error": "site_name and inspection_date required"}), 400
    import time; ref = f"INS-{time.strftime('%Y')}-{int(time.time()*1000)%9999:04d}"
    conn = get_db()
    cur = conn.execute(
        "INSERT INTO site_inspections (ref_number,project_id,site_name,inspection_date,inspector_id,inspection_type,findings,recommendations,status,next_inspection_date,created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (ref, data.get("project_id"), data["site_name"], data["inspection_date"],
         data.get("inspector_id"), data.get("inspection_type","routine"),
         data.get("findings"), data.get("recommendations"), data.get("status","open"),
         data.get("next_inspection_date"), current_user()["id"])
    )
    iid = cur.lastrowid; conn.commit(); conn.close()
    return jsonify({"id": iid, "ref_number": ref}), 201


@app.route("/api/site/inspections/<int:iid>", methods=["PUT"])
@require_permission("construction.edit")
def api_update_inspection(iid):
    data = request.get_json(force=True)
    fields = ["findings","recommendations","status","next_inspection_date"]
    conn = get_db()
    sets, vals = [], []
    for f in fields:
        if f in data: sets.append(f"{f}=?"); vals.append(data[f])
    if sets: conn.execute(f"UPDATE site_inspections SET {','.join(sets)} WHERE id=?", vals+[iid])
    conn.commit(); conn.close()
    return jsonify({"ok": True})


@app.route("/api/site/ncr", methods=["POST"])
@require_permission("construction.create")
def api_create_ncr():
    data = request.get_json(force=True)
    if not data.get("description") or not data.get("issue_date"):
        return jsonify({"error": "description and issue_date required"}), 400
    import time; ref = f"NCR-{time.strftime('%Y')}-{int(time.time()*1000)%9999:04d}"
    conn = get_db()
    cur = conn.execute(
        "INSERT INTO site_ncr (ref_number,project_id,issue_date,description,severity,raised_by,assigned_to,status) VALUES (?,?,?,?,?,?,?,?)",
        (ref, data.get("project_id"), data["issue_date"], data["description"],
         data.get("severity","minor"), data.get("raised_by"), data.get("assigned_to"), "open")
    )
    nid = cur.lastrowid; conn.commit(); conn.close()
    return jsonify({"id": nid, "ref_number": ref}), 201


@app.route("/api/site/specs", methods=["POST"])
@require_permission("construction.create")
def api_create_spec():
    data = request.get_json(force=True)
    if not data.get("title"): return jsonify({"error": "title required"}), 400
    conn = get_db()
    cur = conn.execute(
        "INSERT INTO site_specifications (project_id,title,spec_type,description,revision,approved_by,issue_date,notes,created_by) VALUES (?,?,?,?,?,?,?,?,?)",
        (data.get("project_id"), data["title"], data.get("spec_type","structural"),
         data.get("description"), data.get("revision","Rev A"), data.get("approved_by"),
         data.get("issue_date"), data.get("notes"), current_user()["id"])
    )
    sid = cur.lastrowid; conn.commit(); conn.close()
    return jsonify({"id": sid}), 201

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5050, debug=True)
