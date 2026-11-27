from pathlib import Path
import json
import os
import warnings
import httpx

CONFIG_DIR = Path.home() / ".secguard"
CONFIG_FILE = CONFIG_DIR / "config.json"


NON_CHAT_MODEL_MARKERS = (
    "whisper", "orpheus", "tts", "guard", "playai", "embed", "moderation",
    "imagen", "veo",
)
PREFERRED_CHAT_MODEL_MARKERS = ("20b", "32b", "versatile")


def fetch_active_models(base_url: str, api_key: str) -> list[str]:
    """Fetch available chat models and omit known non-chat models."""
    try:
        url = f"{base_url.rstrip('/')}/models"
        headers = {"Authorization": f"Bearer {api_key}"}
        resp = httpx.get(url, headers=headers, timeout=8.0)
        if resp.status_code != 200:
            return []

        payload = resp.json()
        entries = payload.get("data") if isinstance(payload, dict) else None
        if not isinstance(entries, list):
            return []

        models = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            model_id = entry.get("id")
            if not isinstance(model_id, str) or not model_id:
                continue
            if any(marker in model_id.lower() for marker in NON_CHAT_MODEL_MARKERS):
                continue
            models.append(model_id)
        return models
    except (httpx.HTTPError, ValueError, TypeError, AttributeError):
        return []


def select_active_model(models: list[str]) -> str | None:
    for model in models:
        if any(marker in model.lower() for marker in PREFERRED_CHAT_MODEL_MARKERS):
            return model
    return models[0] if models else None


def fetch_active_model(base_url: str, api_key: str, fallback: str) -> str:
    """Fetch an active model or return the provider-specific fallback."""
    return select_active_model(fetch_active_models(base_url, api_key)) or fallback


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
        models = fetch_active_models(base_url, key)
        model = select_active_model(models)
        if model is None:
            raise ValueError(
                "Groq sohbet modelleri alınamadı. API anahtarını ve /models erişimini kontrol edin."
            )
        return {
            "provider": "groq",
            "base_url": base_url,
            "api_key": key,
            "model": model,
            "models": models,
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
