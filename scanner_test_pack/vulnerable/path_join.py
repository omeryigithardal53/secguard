# Intentionally unsafe: untrusted filename is joined without containment validation.
from pathlib import Path
base = Path("uploads")
name = request_value("filename")
from werkzeug.utils import secure_filename
safe_name = secure_filename(name)
target = (base / safe_name).resolve()
if not target.is_relative_to(base.resolve()):
    raise ValueError("Geçersiz dosya yolu")
content = target.read_text()
