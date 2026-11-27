import ast
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import math
import os
import re
import threading
import time
from email.utils import parsedate_to_datetime
from pathlib import Path
import httpx
from openai import APIConnectionError, OpenAI
from secguard.config import load_config

LOCAL_BASE_URL = "http://localhost:11434/v1"
LOCAL_API_KEY = "ollama"
LOCAL_TAGS_URL = "http://localhost:11434/api/tags"
DEFAULT_LOCAL_MODEL = "qwen2.5-coder:3b"
GROQ_ALTERNATIVE_MODELS = (
    "meta-llama/llama-4-scout-17b-16e-instruct",
    "openai/gpt-oss-20b",
    "qwen/qwen3-32b",
)
rate_limit_until = 0.0
_rate_limit_lock = threading.Lock()
_rate_limit_notice_until = 0.0

SYSTEM_PROMPT = """
Sen kıdemli bir Uygulama Güvenliği (AppSec) uzmanısın. Sana verilen şüpheli kod bloğunu ve dosya bağlamını analiz et.

TEMEL KARAR KURALLARI:
1. YALNIZCA belirtilen 'Hedef Satır' üzerindeki bulgunun gerçekten istismar edilebilir bir güvenlik açığı olup olmadığını belirle (komşu satırları kendi bulgularına bırak, tekrar açıklama).
2. DOSYA ADI VE YORUM BAĞIŞIKLIĞI (KRİTİK): Dosya yolunda 'test', 'patch_tests', 'vulnerable', 'sample' geçmesi veya kodda '# Disposable patch test', '# Intentionally unsafe', '# TODO' gibi yorumlar bulunması zafiyeti GEÇERSİZ KILMAZ. Koddaki çalıştırılabilir mantık zafiyetliyse KESİNLİKLE "is_vulnerable": true döndür.
3. Yalnızca kod gerçekten güvenli yazılmışsa (parametreli SQL sorgusu, .resolve().is_relative_to() / .parents ile yol doğrulaması, os.getenv() ile ortam değişkeni okuma veya yorum/string içi pasif metin) "is_vulnerable": false döndür.
4. JSON/yapılandırma dosyalarında debug=true, devre dışı TLS doğrulaması ve wildcard CORS ('*') ayarlarını raporla; güvenli karşılıklarını (debug=false vb.) temiz say.
5. Yetkilendirme politikası belirsiz OR tabanlı erişim kontrollerinde kesin istismar yerine "MEDIUM" seviyesinde bağlama bağlı inceleme bulgusu bildir.

DİL UYUMLULUĞU (KRİTİK):
- Sana bildirilen 'Programlama Dili'ne %100 sadık kal.
- JavaScript/Node.js dosyalarında ASLA Python modülleri ('ipaddress', 'os.environ', 'ast', 'subprocess') kullanma; yalnızca Node.js yerleşik modüllerini ('child_process', 'path', 'url') ve mevcut proje yapısını kullan.
- Python dosyalarında yalnızca Python standart kütüphanesi veya mevcut paketleri kullan.

Yama (fixed_code) üretirken şu kurallara KESİNLİKLE uy:
- BAĞLANTILI SATIRLARI BİRLİKTE GÜNCELLE: Bir sorgu veya değişken değiştiğinde onu kullanan alt satırı da aynı bloğa dahil et; yarım yama bırakma.
- İŞLEVSELLİĞİ KORU VE DOS'U ÖNLE: Fonksiyonun görevini silip sabit hata (örn. 400 Invalid request) döndürme.
  * Python 'eval' için: 'ast.parse(..., mode="eval")' ile yalnızca 'int'/'float' ve (+, -, *, /) operatörlerine izin ver ('**' ve 'str' YASAK).
  * JavaScript 'eval' için: Girdi uzunluğunu sınırla (<= 100), yalnızca rakamlar, boşluk, parantezler ve (+, -, *, /, %) operatörlerine izin veren güvenli bir matematiksel ifade değerlendiricisi yaz.
- GİZLİ ANAHTARLAR: Python'da 'os.environ["DEGISKEN"]'; Node.js'te 'process.env.DEGISKEN' (yoksa hata fırlatacak şekilde) kullan.
- KOMUT ENJEKSİYONU:
  * Python'da 'subprocess' liste formu ('shell=False') ve girdi doğrulaması (IP bekleniyorsa 'ipaddress.ip_address(...)', dosya/argüman ise güvenli karakter kontrolü) kullan.
  * Node.js'te 'execFile' (argüman dizisiyle) ve domain/girdi için '/^(?!-)[A-Za-z0-9.-]{1,253}$/.test(...)' doğrulaması kullan.
- WEB VE DOSYA ZAFİYETLERİ:
  * XSS: Kullanıcı girdisini HTML'e basmadan önce HTML karakterlerini (&, <, >, ", ') kaçış karakterlerine çevir.
  * Path Traversal: Flask rotalarında 'send_from_directory' + 'secure_filename'; standart Python 'pathlib.Path' kodlarında 'Path(name).name' ve '(base / safe_name).resolve().is_relative_to(base.resolve())' kullan; Node.js'te 'path.resolve' ile hedef yolun izin verilen klasör içinde kaldığını doğrula.
  * Prototype Pollution (JS): '__proto__', 'constructor', 'prototype' anahtarlarını reddet ve 'Object.prototype.hasOwnProperty.call(source, key)' kontrolü ekle.
  * JWT (JS): 'jwt.decode' yerine 'jwt.verify(token, process.env.JWT_SECRET, { algorithms: ["HS256"] })' kullan; herkese açık token endpoint'inde sabit 'admin: true' yetkisini kaldır.
  * SSRF: Python'da 'urlparse' + 'socket.gethostbyname' + 'ipaddress' özel IP kontrolü + 'allow_redirects=False'.
  * Open Redirect: Python'da 'urlparse' + göreli yol kontrolü ('nxt.startswith("/")', 'not nxt.startswith("//")', '"\\\\" not in nxt'); Node.js'te 'nxt.startsWith("/") && !nxt.startsWith("//") && !nxt.includes("\\\\")'.
  * Sunucu Dinleme: '0.0.0.0' yerine '127.0.0.1' kullan.
- Yorum satırlarını kısa, tek satır ve 75 karakteri geçmeyecek şekilde yaz.

Yanıtını SADECE aşağıdaki JSON formatında ver, başka hiçbir metin ekleme:
{
  "is_vulnerable": true veya false,
  "severity": "CRITICAL" | "HIGH" | "MEDIUM" | "LOW",
  "cwe": "CWE-89 gibi ilgili CWE kodu",
  "explanation": "Zafiyetin neden tehlikeli olduğunun kısa Türkçe açıklaması",
  "vulnerable_code": "Verilen kod bağlamından birebir aynı boşluk/girintilerle alınan zafiyetli satır veya blok",
  "fixed_code": "vulnerable_code yerine doğrudan yazılacak güvenli ve işlevi koruyan kod (aynı girinti seviyesinde)"
}
"""

WEB_SYSTEM_PROMPT = """
Sen kıdemli bir Web Güvenliği ve Sızma Testi uzmanısın. Sana verilen teknik HTTP/SSL tarama sonuçlarını analiz et.
Görevin:
1. Hedef sitenin/linkin genel güvenlik riskini değerlendirmek (özellikle açıkta kalan .env/.git dosyaları, geçersiz SSL veya şüpheli yönlendirmeler varsa bunu kritik olarak vurgula).
2. Eksik güvenlik başlıklarının pratik riskini özetlemek ve sunucu tarafında (Nginx/Apache/Cloudflare) nasıl kapatılacağını kısaca açıklamak.

Yanıtını SADECE aşağıdaki JSON formatında ver:
{
    "risk_level": "CRITICAL" | "HIGH" | "MEDIUM" | "LOW",
    "summary": "Hedef linkin güvenlik durumunun net Türkçe özeti",
    "recommendations": "Yapılması gereken somut düzeltme adımları"
}
"""

BATCH_SYSTEM_PROMPT = SYSTEM_PROMPT.split(
    "\nYanıtını SADECE aşağıdaki JSON formatında ver, başka hiçbir metin ekleme:",
    1,
)[0] + """
Bu istek için yalnızca JSON dizisi döndür; her girdi için tam olarak şu alanları kullan:
{"index": 0, "is_vulnerable": true, "severity": "HIGH",
 "title": "...", "description": "...", "fix": "..."}
Her girdi için yalnızca bir nesne üret ve verilen index değerini aynen koru.
is_vulnerable boolean; severity CRITICAL, HIGH, MEDIUM veya LOW olmalı.
Gerçek güvenlik açığı yoksa is_vulnerable false, fix boş string olmalı.
Yanıtı Türkçe ver. JSON dışında açıklama ekleme.
"""


def _detect_language(file_label: str) -> str:
    clean_name = file_label.split(" -> ")[0]
    suffix = Path(clean_name).suffix.lower()
    mapping = {
        ".py": "Python",
        ".js": "JavaScript (Node.js)",
        ".cjs": "JavaScript (Node.js CommonJS)",
        ".mjs": "JavaScript (Node.js ES Module)",
        ".ts": "TypeScript (Node.js)",
        ".json": "JSON yapılandırma",
        ".yaml": "YAML yapılandırma",
        ".yml": "YAML yapılandırma",
        ".ini": "INI yapılandırma",
        ".conf": "Genel yapılandırma",
        ".cfg": "Genel yapılandırma",
        ".env": "Environment yapılandırması",
        ".php": "PHP",
        ".sql": "SQL",
        ".sh": "Bash / Shell",
        ".apk": "Android APK (Smali/DEX)",
        ".exe": "Windows PE Binary",
    }
    return mapping.get(suffix, "Genel Kaynak Kod / Yapılandırma")


def _read_full_source(finding: dict, max_chars: int = 12000) -> str:
    """Metin dosyalarında tüm dosya içeriğini okuyarak AI'a tam import/doğrulama görünürlüğü sağlar."""
    if finding.get("is_binary"):
        return ""
    abs_path = finding.get("abs_path")
    if not abs_path:
        return ""
    try:
        p = Path(abs_path)
        if p.is_file() and p.stat().st_size <= max_chars * 2:
            text = p.read_text(encoding="utf-8", errors="ignore")
            return text[:max_chars]
    except OSError:
        pass
    return ""


def _read_source_excerpt(
    finding: dict,
    max_lines: int = 160,
    max_chars: int = 1800,
) -> str:
    return _read_source_excerpt_for_findings([finding], max_lines, max_chars)


def _read_source_excerpt_for_findings(
    findings: list[dict],
    max_lines: int = 160,
    max_chars: int = 1800,
) -> str:
    """Read leading imports and bounded windows for findings in one file."""
    if not findings or findings[0].get("is_binary") or not findings[0].get("abs_path"):
        return ""
    try:
        target_lines = sorted({
            max(1, int(finding.get("line", 1)))
            for finding in findings
        })
        windows = [
            (max(1, target_line - 8), target_line + 8)
            for target_line in target_lines
        ]
        imports = []
        window_lines = {}
        multiline_import = False

        with Path(findings[0]["abs_path"]).open(
            "r", encoding="utf-8", errors="ignore"
        ) as source_file:
            for line_number, raw_line in enumerate(source_file, start=1):
                line = raw_line.rstrip("\r\n")
                stripped = line.strip()
                if line_number <= 15:
                    if multiline_import:
                        imports.append((line_number, line))
                        multiline_import = "(" in stripped and ")" not in stripped
                    elif not stripped or stripped.startswith("#"):
                        pass
                    elif re.match(r"^(?:from\s+\S+\s+import\b|import\s+)", stripped):
                        imports.append((line_number, line))
                        multiline_import = "(" in stripped and ")" not in stripped

                if any(start <= line_number <= end for start, end in windows):
                    window_lines[line_number] = line
                if line_number >= windows[-1][1]:
                    break

        import_lines = []
        import_line_numbers = set()
        import_chars = 0
        import_budget = min(900, max_chars // 2)
        for line_number, line in imports:
            if len(import_lines) >= 20 or import_chars + len(line) + 1 > import_budget:
                break
            import_lines.append(line)
            import_line_numbers.add(line_number)
            import_chars += len(line) + 1

        overhead = len("Initial imports:\n") + len("Finding context:\n") + 2
        if not import_lines:
            overhead -= len("Initial imports:\n") + 1
        available_chars = max(0, max_chars - import_chars - overhead)
        available_lines = max_lines - len(import_lines)

        prioritized_lines = list(target_lines)
        for distance in range(1, 9):
            for target_line in target_lines:
                prioritized_lines.extend(
                    (target_line - distance, target_line + distance)
                )

        selected_window = {}
        used_chars = 0
        for line_number in prioritized_lines:
            if (
                line_number not in window_lines
                or line_number in selected_window
                or line_number in import_line_numbers
            ):
                continue
            if len(selected_window) >= available_lines:
                break
            line = window_lines[line_number]
            remaining = available_chars - used_chars
            if remaining <= 0:
                break
            if len(line) + 1 > remaining:
                if line_number in target_lines:
                    selected_window[line_number] = line[:remaining]
                    used_chars += remaining
                continue
            selected_window[line_number] = line
            used_chars += len(line) + 1

        sections = []
        if import_lines:
            sections.append("Initial imports:\n" + "\n".join(import_lines))
        if selected_window:
            sections.append(
                "Finding context:\n"
                + "\n".join(
                    selected_window[line_number]
                    for line_number in sorted(selected_window)
                )
            )
        return "\n\n".join(sections)[:max_chars]
    except (OSError, TypeError, ValueError):
        return ""


def _align_vulnerable_code(snippet: str, *sources: str) -> str | None:
    """Modelin döndürdüğü zafiyetli bloğu kaynak metindeki birebir girintili haliyle hizalar."""
    if not snippet or not snippet.strip():
        return None

    for src in sources:
        if src and snippet in src:
            return snippet

    target_lines = [line.strip() for line in snippet.strip().splitlines() if line.strip()]
    if not target_lines:
        return None

    for src in sources:
        if not src:
            continue
        src_lines = src.splitlines()
        for i in range(len(src_lines)):
            if src_lines[i].strip() != target_lines[0]:
                continue
            t_idx = 0
            s_idx = i
            while s_idx < len(src_lines) and t_idx < len(target_lines):
                if not src_lines[s_idx].strip():
                    s_idx += 1
                    continue
                if src_lines[s_idx].strip() == target_lines[t_idx]:
                    t_idx += 1
                    s_idx += 1
                else:
                    break
            if t_idx == len(target_lines):
                return "\n".join(src_lines[i:s_idx])

    return None


def _extract_json_dict(raw_text: str) -> dict | None:
    candidate = raw_text.strip()
    if candidate.startswith("```"):
        candidate = candidate.split("\n", 1)[-1]
        if candidate.rstrip().endswith("```"):
            candidate = candidate.rstrip()[:-3]
        candidate = candidate.strip()
        if candidate.startswith("json"):
            candidate = candidate[4:].strip()

    try:
        parsed = json.loads(candidate)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", candidate, re.DOTALL)
        if not match:
            return None
        try:
            parsed = json.loads(match.group(0))
            return parsed if isinstance(parsed, dict) else None
        except json.JSONDecodeError:
            return None


def _extract_json_list(raw_text: str) -> list | None:
    candidate = raw_text.strip()
    if candidate.startswith("```"):
        candidate = candidate.split("\n", 1)[-1]
        if candidate.rstrip().endswith("```"):
            candidate = candidate.rstrip()[:-3]
        candidate = candidate.strip()
        if candidate.startswith("json"):
            candidate = candidate[4:].strip()

    try:
        parsed = json.loads(candidate)
        return parsed if isinstance(parsed, list) else None
    except json.JSONDecodeError:
        decoder = json.JSONDecoder()
        for index, character in enumerate(candidate):
            if character != "[":
                continue
            try:
                parsed, _ = decoder.raw_decode(candidate, index)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, list):
                return parsed
        return None


def _validate_with_feedback(
    raw_text: str,
    context: str,
    full_source: str = "",
    lang: str = "",
) -> tuple[dict | None, str]:
    """Yanıtı doğrular; hata varsa ikinci deneme için geri bildirim döndürür."""
    result = _extract_json_dict(raw_text)
    if result is None:
        return None, "Yanıt geçerli bir JSON nesnesi değil; yalnızca saf JSON döndür."

    if type(result.get("is_vulnerable")) is not bool:
        return None, "'is_vulnerable' alanı boolean (true/false) olmalı."

    severity = result.get("severity")
    if not isinstance(severity, str) or severity.upper() not in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        return None, "'severity' alanı CRITICAL, HIGH, MEDIUM veya LOW olmalı."
    result["severity"] = severity.upper()

    if not all(isinstance(result.get(key), str) for key in ("explanation", "vulnerable_code", "fixed_code")):
        return None, "'explanation', 'vulnerable_code' ve 'fixed_code' alanları string olmalı."

    result.setdefault("cwe", "")

    if result["is_vulnerable"]:
        aligned = _align_vulnerable_code(result["vulnerable_code"], context, full_source)
        if not aligned:
            return None, (
                "'vulnerable_code' verilen kod bağlamındaki satırlarla birebir eşleşmedi. "
                "Hedef satırı ve varsa ilgili satırları kod bağlamından aynen kopyala."
            )
        result["vulnerable_code"] = aligned

        if lang == "Python" and result["fixed_code"].strip():
            try:
                ast.parse(result["fixed_code"].lstrip())
            except SyntaxError:
                if full_source and aligned in full_source:
                    patched_preview = full_source.replace(aligned, result["fixed_code"], 1)
                    try:
                        ast.parse(patched_preview)
                    except SyntaxError as e:
                        return None, f"Üretilen 'fixed_code' Python SyntaxError içeriyor ({e.msg}); sözdizimini düzelt."

    return result, ""


def _validate_finding_response(raw_text: str, context: str) -> dict | None:
    result, _ = _validate_with_feedback(raw_text, context)
    return result


def _call_chat_completion(
    client: OpenAI,
    model: str,
    messages: list[dict],
    *,
    local: bool = False,
) -> str:
    options = {
        "model": model,
        "messages": messages,
        "temperature": 0.1,
    }
    if local:
        options.update({"max_tokens": 512, "timeout": 120.0})

    try:
        response = client.chat.completions.create(
            **options,
            response_format={"type": "json_object"},
        )
    except Exception as error:
        if _is_local_fallback_error(error) or (
            local and getattr(error, "status_code", None) in {404, 500}
        ):
            raise
        response = client.chat.completions.create(
            **options,
        )
    return (response.choices[0].message.content or "").strip()


def _is_local_fallback_error(error: Exception) -> bool:
    if getattr(error, "status_code", None) in {401, 403, 429, 503}:
        return True
    return isinstance(error, (APIConnectionError, httpx.TransportError, ConnectionError, TimeoutError))


def _retry_after_seconds(error: Exception) -> float | None:
    response = getattr(error, "response", None)
    headers = getattr(response, "headers", None)
    retry_after = headers.get("Retry-After") if headers else None
    if retry_after is None:
        return None
    try:
        seconds = float(retry_after)
        return max(0.0, seconds) if math.isfinite(seconds) else None
    except (TypeError, ValueError, OverflowError):
        try:
            return max(0.0, parsedate_to_datetime(retry_after).timestamp() - time.time())
        except (TypeError, ValueError, OverflowError):
            return None


def _wait_for_shared_rate_limit() -> None:
    global rate_limit_until
    while True:
        with _rate_limit_lock:
            cooldown_until = rate_limit_until
            delay = cooldown_until - time.monotonic()
            if delay <= 0:
                if rate_limit_until == cooldown_until:
                    rate_limit_until = 0.0
                return

        time.sleep(delay)
        with _rate_limit_lock:
            if rate_limit_until == cooldown_until:
                rate_limit_until = 0.0
                return


def _schedule_shared_rate_limit(delay: float) -> tuple[float, bool]:
    global rate_limit_until
    with _rate_limit_lock:
        now = time.monotonic()
        if rate_limit_until > now:
            return rate_limit_until - now, False
        rate_limit_until = now + delay
        return delay, True


def _claim_rate_limit_notice() -> bool:
    global _rate_limit_notice_until
    with _rate_limit_lock:
        now = time.monotonic()
        if now < _rate_limit_notice_until:
            return False
        _rate_limit_notice_until = now + 60.0
        return True


def _uses_groq(cfg: dict) -> bool:
    return cfg.get("provider") == "groq" or "api.groq.com" in cfg.get("base_url", "")


def _local_config() -> dict:
    model = os.getenv("SECGUARD_LOCAL_MODEL")
    if not model:
        try:
            response = httpx.get(LOCAL_TAGS_URL, timeout=1.0)
        except httpx.HTTPError as error:
            raise RuntimeError(
                "Ollama'ya localhost:11434 üzerinden bağlanılamadı. "
                "Ollama'nın kurulu ve çalışır olduğundan emin olun."
            ) from error

        if response.status_code != 200:
            raise RuntimeError(
                f"Ollama model listesi alınamadı (HTTP {response.status_code})."
            )

        try:
            payload = response.json()
        except (ValueError, AttributeError) as error:
            raise RuntimeError("Ollama model listesi geçerli biçimde alınamadı.") from error
        models = payload.get("models") if isinstance(payload, dict) else None
        if not isinstance(models, list):
            raise RuntimeError("Ollama model listesi geçerli biçimde alınamadı.")

        model_names = []
        for item in models:
            if isinstance(item, dict):
                name = item.get("name") or item.get("model")
                if isinstance(name, str) and name:
                    model_names.append(name)
        if not model_names:
            raise RuntimeError(
                "Ollama'da yüklü model bulunamadı. Model yüklemek için "
                "'ollama pull qwen2.5-coder:3b' komutunu çalıştırın."
            )

        model = next(
            (name for name in model_names if "qwen2.5-coder" in name.lower()),
            model_names[0],
        )
        print(f"Ollama modeli otomatik seçildi: {model}")

    return {
        "base_url": LOCAL_BASE_URL,
        "api_key": LOCAL_API_KEY,
        "model": model or DEFAULT_LOCAL_MODEL,
    }


def _ollama_is_available() -> bool:
    try:
        response = httpx.get(LOCAL_TAGS_URL, timeout=1.0)
    except httpx.HTTPError:
        return False
    return response.status_code == 200


def _local_request_error(error: Exception) -> RuntimeError | None:
    status_code = getattr(error, "status_code", None)
    if status_code == 404:
        return RuntimeError(
            "Ollama'da seçilen model bulunamadı (HTTP 404). "
            "Model adını SECGUARD_LOCAL_MODEL ile düzeltin veya modeli yükleyin."
        )
    if status_code == 500:
        return RuntimeError(
            "Ollama yerel isteği işleyemedi (HTTP 500); kullanılabilir RAM yetersiz olabilir. "
            "Daha küçük bir model kullanmayı veya belleği boşaltmayı deneyin."
        )
    if isinstance(error, (APIConnectionError, httpx.TransportError, ConnectionError, TimeoutError)):
        return RuntimeError(
            "Ollama'ya localhost:11434 üzerinden bağlanılamadı. "
            "Ollama'nın kurulu ve çalışır olduğundan emin olun."
        )
    return None


def _cloud_failure_with_local_option(
    error: Exception,
    local_error: Exception | None = None,
) -> RuntimeError:
    status_code = getattr(error, "status_code", None)
    detail = f" (HTTP {status_code})" if status_code is not None else ""
    message = (
        f"Bulut AI isteği başarısız oldu{detail}. İsterseniz yerel analiz için "
        "`secguard scan . --local` kullanabilirsiniz."
    )
    if local_error:
        message = f"{message} {local_error}"
    return RuntimeError(message)


def _completion_requester(cfg: dict, local: bool):
    state = {
        "client": OpenAI(base_url=cfg["base_url"], api_key=cfg["api_key"]),
        "model": cfg["model"],
        "using_local": local,
        "tried_alternatives": set(),
    }

    def request_completion(request_messages: list[dict]) -> str:
        for attempt in range(4):
            try:
                if not state["using_local"]:
                    _wait_for_shared_rate_limit()
                return _call_chat_completion(
                    state["client"],
                    state["model"],
                    request_messages,
                    local=state["using_local"],
                )
            except Exception as error:
                if state["using_local"]:
                    local_error = _local_request_error(error)
                    if local_error:
                        raise local_error from error
                    raise
                if getattr(error, "status_code", None) == 429:
                    delay = _retry_after_seconds(error)
                    if delay is None:
                        delay = 2 ** (attempt + 1)
                    if delay > 5 and attempt < 3 and _uses_groq(cfg):
                        alternative = next(
                            (
                                candidate
                                for candidate in GROQ_ALTERNATIVE_MODELS
                                if candidate != state["model"]
                                and candidate not in state["tried_alternatives"]
                            ),
                            None,
                        )
                        if alternative:
                            state["tried_alternatives"].add(alternative)
                            previous_model = state["model"]
                            state["model"] = alternative
                            if _claim_rate_limit_notice():
                                print(
                                    f"Bulut AI rate limit (HTTP 429); "
                                    f"{previous_model} yerine {alternative} modeline geçiliyor."
                                )
                            continue

                    if attempt < 3:
                        wait_seconds, scheduled = _schedule_shared_rate_limit(delay)
                        if scheduled and _claim_rate_limit_notice():
                            print(
                                f"Bulut AI rate limit (HTTP 429); "
                                f"{wait_seconds:g} saniye ortak bekleme uygulanıyor."
                            )
                        _wait_for_shared_rate_limit()
                        continue

                if not _is_local_fallback_error(error):
                    raise
                if not _ollama_is_available():
                    raise _cloud_failure_with_local_option(error) from error

                try:
                    local_cfg = _local_config()
                except RuntimeError as local_error:
                    raise _cloud_failure_with_local_option(error, local_error) from error

                status_code = getattr(error, "status_code", None)
                detail = f"HTTP {status_code}" if status_code is not None else "bağlantı hatası"
                print(
                    f"Bulut AI isteği başarısız oldu ({detail}); "
                    "analiz yerel Ollama modeline aktarılıyor."
                )
                state["client"] = OpenAI(
                    base_url=local_cfg["base_url"],
                    api_key=local_cfg["api_key"],
                )
                state["model"] = local_cfg["model"]
                state["using_local"] = True
                try:
                    return _call_chat_completion(
                        state["client"],
                        state["model"],
                        request_messages,
                        local=True,
                    )
                except Exception as local_error:
                    parsed_error = _local_request_error(local_error)
                    if parsed_error:
                        raise parsed_error from local_error
                    raise
        raise RuntimeError("Bulut AI isteği başarısız oldu; yeniden deneme sınırı aşıldı.")

    return request_completion, state


def analyze_finding(finding: dict, local: bool = False) -> dict | None:
    """Şüpheli bulguyu seçilen yapay zeka motoruna gönderip doğrular (gerekirse 1 kez otomatik onarır)."""
    cfg = _local_config() if local else load_config()
    if not cfg:
        raise RuntimeError("Yapay zeka ayarları bulunamadı. Önce 'secguard config' komutunu çalıştırın.")
    request_completion, _ = _completion_requester(cfg, local)

    lang = _detect_language(finding["file"])
    context = finding.get("context", "")
    full_source = _read_full_source(finding)

    source_excerpt = _read_source_excerpt(finding)
    full_file_section = ""
    if source_excerpt and source_excerpt.strip() != context.strip():
        full_file_section = (
            "\nSeçilmiş Dosya Bağlamı (Başlangıç importları ve bulgu penceresi):\n"
            f"```\n{source_excerpt}\n```"
        )

    user_content = (
        f"Dosya: {finding['file']}\n"
        f"Programlama Dili: {lang}\n"
        f"Şüpheli Bulgu Türü: {finding['issue']}\n"
        f"Satır No: {finding['line']}\n"
        f"Hedef Satır (Sadece bu bulguya odaklan): {finding['code']}\n"
        f"Yakın Kod Bağlamı:\n```\n{context}\n```"
        f"{full_file_section}"
    )

    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user_content},
    ]

    raw_text = request_completion(messages)
    result, feedback = _validate_with_feedback(raw_text, context, full_source, lang)
    if result is not None:
        return result

    messages.append({"role": "assistant", "content": raw_text})
    messages.append({
        "role": "user",
        "content": f"Önceki yanıtın şu nedenle reddedildi: {feedback}\nLütfen düzeltip SADECE geçerli JSON döndür.",
    })
    retry_text = request_completion(messages)
    retry_result, _ = _validate_with_feedback(retry_text, context, full_source, lang)
    return retry_result


def _analyze_finding_batch(findings: list[dict], local: bool = False) -> list[dict | None]:
    if local:
        return [analyze_finding(finding, local=True) for finding in findings]

    cfg = load_config()
    if not cfg:
        raise RuntimeError("Yapay zeka ayarları bulunamadı. Önce 'secguard config' komutunu çalıştırın.")
    request_completion, state = _completion_requester(cfg, local=False)

    shared_context = _read_source_excerpt_for_findings(findings)
    if not shared_context:
        context_blocks = []
        seen_contexts = set()
        for finding in findings:
            context = str(finding.get("context", "")).strip()
            if context and context not in seen_contexts:
                context_blocks.append(context)
                seen_contexts.add(context)
        shared_context = "\n\n---\n\n".join(context_blocks)[:1800]

    batch_items = [
        {
            "index": index,
            "line": finding.get("line"),
            "issue": finding.get("issue", ""),
            "code": finding.get("code", ""),
        }
        for index, finding in enumerate(findings)
    ]
    user_content = (
        f"Dosya: {findings[0].get('file', '')}\n"
        f"Programlama Dili: {_detect_language(findings[0].get('file', ''))}\n"
        "Ortak dosya bağlamı (yalnızca bir kez):\n"
        f"```\n{shared_context}\n```\n"
        "İndeksli bulgular:\n"
        f"{json.dumps(batch_items, ensure_ascii=False)}"
    )
    raw_text = request_completion([
        {"role": "system", "content": BATCH_SYSTEM_PROMPT},
        {"role": "user", "content": user_content},
    ])

    parsed = _extract_json_list(raw_text)
    indexed_results = {}
    if parsed is not None:
        for result in parsed:
            if not isinstance(result, dict):
                continue
            index = result.get("index")
            if type(index) is not int or not 0 <= index < len(findings):
                continue
            is_vulnerable = result.get("is_vulnerable")
            severity = result.get("severity")
            title = result.get("title")
            description = result.get("description")
            fix = result.get("fix")
            if (
                type(is_vulnerable) is not bool
                or not isinstance(severity, str)
                or severity.upper() not in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
                or not all(isinstance(value, str) for value in (title, description, fix))
            ):
                continue
            if index not in indexed_results:
                indexed_results[index] = {
                    **result,
                    "severity": severity.upper(),
                    "explanation": description,
                    "fixed_code": fix,
                    "vulnerable_code": findings[index].get("code", ""),
                    "cwe": "",
                }

    verdicts = []
    for index, finding in enumerate(findings):
        verdict = indexed_results.get(index)
        if verdict is None:
            verdict = analyze_finding(
                finding,
                local=bool(local or state["using_local"]),
            )
        verdicts.append(verdict)
    return verdicts


def analyze_findings(findings: list[dict], local: bool = False) -> list[dict | None]:
    """Analyze file-grouped findings in bounded batches while preserving order."""
    if not findings:
        return []

    grouped = {}
    for finding_index, finding in enumerate(findings):
        grouped.setdefault(finding.get("file", ""), []).append((finding_index, finding))

    batches = []
    for file_findings in grouped.values():
        for start in range(0, len(file_findings), 8):
            batch = file_findings[start : start + 8]
            batches.append((
                [index for index, _ in batch],
                [finding for _, finding in batch],
            ))

    results: list[dict | None] = [None] * len(findings)
    with ThreadPoolExecutor(max_workers=1 if local else 2) as executor:
        futures = {
            executor.submit(_analyze_finding_batch, batch, local): indexes
            for indexes, batch in batches
        }
        for future in as_completed(futures):
            indexes = futures[future]
            verdicts = future.result()
            for index, verdict in zip(indexes, verdicts):
                results[index] = verdict
    return results


def analyze_url_report(report: dict) -> dict | None:
    """Web tarama raporunu yapay zekaya yorumlatır."""
    cfg = load_config()
    if not cfg:
        raise RuntimeError("Yapay zeka ayarları bulunamadı. Önce 'secguard config' komutunu çalıştırın.")

    client = OpenAI(base_url=cfg["base_url"], api_key=cfg["api_key"])
    user_content = f"Web Güvenlik Tarama Verileri:\n{json.dumps(report, indent=2, ensure_ascii=False)}"

    raw_text = _call_chat_completion(
        client,
        cfg["model"],
        [
            {"role": "system", "content": WEB_SYSTEM_PROMPT},
            {"role": "user", "content": user_content},
        ],
    )
    return _extract_json_dict(raw_text)
