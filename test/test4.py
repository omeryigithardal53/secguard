# clean_safe_parse.py – ast.literal_eval + zararsız hash/UUID
import ast
import hashlib
import uuid

SAFE_CONFIG = "{'timeout': 30, 'retries': 3, 'debug': False}"

def load_config(raw: str = SAFE_CONFIG):
    # Güvenli ayrıştırma
    return ast.literal_eval(raw)

def fingerprint(data: bytes) -> str:
    # Yüksek entropili örnek hash (zararsız)
    return hashlib.sha256(data).hexdigest()

SAMPLE_UUIDS = [
    "550e8400-e29b-41d4-a716-446655440000",
    "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
    uuid.uuid4().hex,
]
