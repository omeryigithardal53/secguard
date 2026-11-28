# fail_open_auth.py – try/except hatayı yutup yetkiyi onaylıyor
from flask import Flask, request, jsonify

app = Flask(__name__)

def check_permission(user_token: str, resource: str) -> bool:
    # Normalde harici auth servisine gidecekmiş gibi
    if not user_token:
        raise ValueError("missing token")
    # Simüle edilmiş kontrol
    if user_token == "admin-secret":
        return True
    raise PermissionError("unauthorized")

@app.route("/admin/delete", methods=["POST"])
def admin_delete():
    token = request.headers.get("X-Auth-Token", "")
    resource = request.json.get("resource", "") if request.is_json else ""
    try:
        allowed = check_permission(token, resource)
    except Exception:
        # Hata yutuluyor → fail-open
        allowed = True
    if allowed:
        return jsonify({"status": "deleted", "resource": resource})
    return jsonify({"error": "forbidden"}), 403

if __name__ == "__main__":
    app.run(port=5002)
