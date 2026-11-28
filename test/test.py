# api_handler.py
from flask import Flask, request, jsonify
from db_service import fetch_user_orders

app = Flask(__name__)

@app.route("/orders", methods=["GET"])
def get_orders():
    user_id = request.args.get("user_id")  # tainted
    if not user_id:
        return jsonify({"error": "user_id required"}), 400
    # Parametre doğrulanmadan başka modüle aktarılıyor
    results = fetch_user_orders(user_id)
    return jsonify(results)

if __name__ == "__main__":
    app.run(debug=True)
