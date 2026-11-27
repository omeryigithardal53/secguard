# Intentionally unsafe: shell command is assembled from an untrusted string.
import subprocess
filename = request_value("filename")
subprocess.run(["viewer", filename], shell=False)
