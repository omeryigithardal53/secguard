# Disposable patch test. Expected remediation: parameterized SQL.
record = request_value("record")
sql = "SELECT * FROM inventory WHERE record = '" + record + "'"
db.execute(sql)
