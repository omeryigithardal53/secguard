# clean_sql.py – parametreli sorgu, false-positive tuzağı
import sqlite3
import uuid

def get_user_by_id(user_id: str):
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    # Parametreli → güvenli
    cursor.execute(
        "SELECT id, email, created_at FROM users WHERE id = ?",
        (user_id,)
    )
    row = cursor.fetchone()
    conn.close()
    return row

def generate_session_token():
    # Yüksek entropili ama zararsız
    return str(uuid.uuid4()) + "-" + uuid.uuid4().hex
