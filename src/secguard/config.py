from pathlib import Path
import json
import os
import warnings
import httpx

CONFIG_DIR = Path.home() / ".secguard"
CONFIG_FILE = CONFIG_DIR / "config.json"


def fetch_active_model(base_url: str, api_key: str, fallback: str) -> str:
    """Sağlayıcının API'sinden aktif modelleri çekip kod analizi için en uygununu seçer."""
    try:
        url = f"{base_url.rstrip('/')}/models"
        headers = {"Authorization": f"Bearer {api_key}"}
        resp = httpx.get(url, headers=headers, timeout=8.0)
        if resp.status_code != 200:
            return fallback

        models = [m["id"] for m in resp.json().get("data", []) if "id" in m]
        # Ses, görsel veya güvenlik filtresi modellerini ele
        blocked = ("whisper", "tts", "guard", "orpheus", "playai", "embed", "imagen", "veo")
        chat_models = [m for m in models if not any(b in m.lower() for b in blocked)]

        if not chat_models:
            return fallback

        preferred = ("llama-4", "qwen", "deepseek", "gpt-oss", "llama-3.1", "gemini-2.5", "gemini-2.0")
        for kw in preferred:
            for m in chat_models:
                if kw in m.lower():
                    return m

        return chat_models[0]
    except Exception:
        return fallback


def detect_provider_from_key(raw_key: str) -> dict:
    """API anahtarının önekine bakarak sağlayıcıyı ve aktif modeli otomatik belirler."""
    key = raw_key.strip()

    if not key or key.lower() == "ollama":
        return {
            "provider": "ollama",
            "base_url": "http://localhost:11434/v1",
            "api_key": "ollama",
            "model": "qwen2.5-coder:7b",
        }

    if key.startswith("gsk_"):
        base_url = "https://api.groq.com/openai/v1"
        return {
            "provider": "groq",
            "base_url": base_url,
            "api_key": key,
            "model": fetch_active_model(base_url, key, "llama-3.1-8b-instant"),
        }

    if key.startswith("AIza"):
        base_url = "https://generativelanguage.googleapis.com/v1beta/openai/"
        return {
            "provider": "gemini",
            "base_url": base_url,
            "api_key": key,
            "model": fetch_active_model(base_url, key, "gemini-2.5-flash"),
        }

    if key.startswith("sk-or-"):
        base_url = "https://openrouter.ai/api/v1"
        return {
            "provider": "openrouter",
            "base_url": base_url,
            "api_key": key,
            "model": fetch_active_model(base_url, key, "qwen/qwen-2.5-coder-32b-instruct:free"),
        }

    raise ValueError(
        "API anahtarı tanınamadı. Geçerli bir Groq (gsk_...), Gemini (AIza...) veya OpenRouter (sk-or-...) anahtarı girin."
    )


def save_config(provider_name: str, base_url: str, api_key: str, model: str) -> None:
    """Kullanıcı ayarlarını JSON formatında yerel diske kaydeder."""
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    data = {
        "provider": provider_name,
        "base_url": base_url,
        "api_key": api_key,
        "model": model,
    }
    CONFIG_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")
    try:
        os.chmod(CONFIG_FILE, 0o600)
    except OSError as error:
        warnings.warn(
            f"Yapılandırma dosyası izinleri 0o600 yapılamadı: {error}",
            RuntimeWarning,
            stacklevel=2,
        )


def load_config() -> dict | None:
    """Kayıtlı ayarları okur; henüz ayar yapılmadıysa None döndürür."""
    if not CONFIG_FILE.exists():
        return None
    try:
        return json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None
