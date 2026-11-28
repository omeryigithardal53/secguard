# ssrf_endpoint.py
from flask import Flask, request, jsonify
import requests

app = Flask(__name__)

@app.route("/fetch", methods=["POST"])
def fetch_url():
    data = request.get_json(silent=True) or {}
    target = data.get("url")  # user-controlled
    if not target:
        return jsonify({"error": "url required"}), 400
    # Doğrulama yok → SSRF
    resp = requests.get(target, timeout=5)
    return jsonify({
        "status": resp.status_code,
        "body_preview": resp.text[:500]
    })

if __name__ == "__main__":
    app.run(port=5001)
