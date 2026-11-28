# vulnerable_utf16.py – encoding ile gizlenmeye çalışılan zafiyet
import os
import subprocess

def run_user_cmd(cmd):
    # Kullanıcı girdisi doğrudan shell'e
    result = subprocess.check_output(cmd, shell=True)
    return result.decode("utf-8", errors="ignore")

user_input = input("Komut: ")
print(run_user_cmd(user_input))
