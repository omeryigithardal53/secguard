# db_service.py
import sqlite3

def fetch_user_orders(user_id):
    conn = sqlite3.connect("orders.db")
    cursor = conn.cursor()
    # Inter-procedural taint sink: string format ile SQL
    query = f"SELECT * FROM orders WHERE user_id = '{user_id}' ORDER BY created_at DESC"
    cursor.execute(query)
    rows = cursor.fetchall()
    conn.close()
    return [{"id": r[0], "item": r[1], "amount": r[2]} for r in rows]
