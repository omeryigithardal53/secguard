# Safe pattern: bind parameter rather than concatenate input into SQL.
user_id = request_value("user_id")
cursor.execute("SELECT display_name FROM accounts WHERE id = ?", (user_id,))
