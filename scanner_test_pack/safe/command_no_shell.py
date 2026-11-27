# Safer process invocation: argument vector, shell disabled.
import subprocess
filename = request_value("filename")
subprocess.run(["viewer", filename], shell=False, check=True)
