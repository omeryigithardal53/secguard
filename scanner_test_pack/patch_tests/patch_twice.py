# Idempotency case: applying the same fix twice should not keep changing the file.
record = request_value("record")
sql = "SELECT * FROM inventory WHERE record = '" + record + "'"
db.execute(sql)
