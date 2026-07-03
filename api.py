"""
REST API for the Enterprise Access Governance System.

Run: python3 api.py
Then: curl http://localhost:5000/users

Note: Uses Flask (not FastAPI) because this sandbox environment has no
internet access to install FastAPI. Flask covers the same REST needs;
swapping frameworks later would only touch this file.
"""

from flask import Flask, request, jsonify
from db import init_db
from services import user_service, role_service, request_service, audit_service

app = Flask(__name__)


def error_response(e, code=400):
    return jsonify({"error": str(e)}), code


# ---------- Users ----------

@app.route("/users", methods=["GET"])
def list_users():
    return jsonify(user_service.list_users())


@app.route("/users", methods=["POST"])
def create_user():
    data = request.get_json(force=True)
    try:
        uid = user_service.create_user(data["username"], data["email"],
                                        actor=data.get("actor", "api"))
        return jsonify({"id": uid}), 201
    except (user_service.ServiceError, KeyError) as e:
        return error_response(e)


@app.route("/users/<int:user_id>", methods=["GET"])
def get_user(user_id):
    user = user_service.get_user(user_id)
    if not user:
        return error_response("User not found", 404)
    user["roles"] = user_service.get_user_roles(user_id)
    return jsonify(user)


@app.route("/users/<int:user_id>/deactivate", methods=["POST"])
def deactivate_user(user_id):
    data = request.get_json(force=True, silent=True) or {}
    try:
        user_service.deactivate_user(user_id, actor=data.get("actor", "api"))
        return jsonify({"status": "deactivated"})
    except user_service.ServiceError as e:
        return error_response(e)


# ---------- Roles & Permissions ----------

@app.route("/roles", methods=["GET"])
def list_roles():
    return jsonify(role_service.list_roles())


@app.route("/roles", methods=["POST"])
def create_role():
    data = request.get_json(force=True)
    try:
        rid = role_service.create_role(data["name"], data.get("description", ""),
                                        actor=data.get("actor", "api"))
        return jsonify({"id": rid}), 201
    except (role_service.ServiceError, KeyError) as e:
        return error_response(e)


@app.route("/permissions", methods=["GET"])
def list_permissions():
    return jsonify(role_service.list_permissions())


@app.route("/permissions", methods=["POST"])
def create_permission():
    data = request.get_json(force=True)
    try:
        pid = role_service.create_permission(data["name"], data.get("description", ""),
                                              actor=data.get("actor", "api"))
        return jsonify({"id": pid}), 201
    except (role_service.ServiceError, KeyError) as e:
        return error_response(e)


@app.route("/roles/<int:role_id>/permissions", methods=["POST"])
def assign_permission(role_id):
    data = request.get_json(force=True)
    try:
        role_service.assign_permission_to_role(role_id, data["permission_id"],
                                                actor=data.get("actor", "api"))
        return jsonify({"status": "assigned"})
    except (role_service.ServiceError, KeyError) as e:
        return error_response(e)


# ---------- Access Requests ----------

@app.route("/requests", methods=["GET"])
def list_pending_requests():
    return jsonify(request_service.list_pending_requests())


@app.route("/requests", methods=["POST"])
def create_request():
    data = request.get_json(force=True)
    try:
        req_id = request_service.request_access(
            data["user_id"], data["role_id"],
            justification=data.get("justification", ""),
            duration_days=data.get("duration_days"),
        )
        return jsonify({"id": req_id}), 201
    except (request_service.ServiceError, KeyError) as e:
        return error_response(e)


@app.route("/requests/<int:request_id>/approve", methods=["POST"])
def approve_request(request_id):
    data = request.get_json(force=True)
    try:
        request_service.approve_request(request_id, data["approver"], data.get("note", ""))
        return jsonify({"status": "approved"})
    except (request_service.ServiceError, KeyError) as e:
        return error_response(e)


@app.route("/requests/<int:request_id>/deny", methods=["POST"])
def deny_request(request_id):
    data = request.get_json(force=True)
    try:
        request_service.deny_request(request_id, data["approver"], data.get("note", ""))
        return jsonify({"status": "denied"})
    except (request_service.ServiceError, KeyError) as e:
        return error_response(e)


@app.route("/expire-check", methods=["POST"])
def run_expiry_check():
    count = request_service.check_and_expire_grants()
    return jsonify({"expired": count})


# ---------- Audit ----------

@app.route("/audit-log", methods=["GET"])
def get_audit_log():
    limit = int(request.args.get("limit", 100))
    rows = audit_service.get_log(limit)
    return jsonify([
        {"id": r[0], "ts": r[1], "actor": r[2], "action": r[3], "details": r[4]}
        for r in rows
    ])


@app.route("/audit-log/verify", methods=["GET"])
def verify_audit_log():
    ok, bad_id = audit_service.verify_log_integrity()
    return jsonify({"intact": ok, "first_broken_entry_id": bad_id})


if __name__ == "__main__":
    init_db()
    app.run(debug=True, port=5000)
