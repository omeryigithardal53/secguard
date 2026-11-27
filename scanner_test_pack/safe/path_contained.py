# Safe pattern: resolve target and ensure it remains under the storage directory.
from pathlib import Path
base = Path("uploads").resolve()
name = request_value("filename")
target = (base / name).resolve()
if target != base and base not in target.parents:
    raise ValueError("Invalid path")
content = target.read_text()
