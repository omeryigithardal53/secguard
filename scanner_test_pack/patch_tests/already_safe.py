# Patcher should leave this file unchanged.
record = request_value("record")
db.execute("SELECT * FROM inventory WHERE record = ?", (record,))
