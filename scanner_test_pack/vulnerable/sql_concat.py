# Intentionally unsafe: user input is concatenated into SQL text.
user_id = request_value("user_id")
cursor.execute("SELECT display_name FROM accounts WHERE id = %s", (user_id,))
