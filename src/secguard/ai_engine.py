import json
from pathlib import Path
from openai import OpenAI
from secguard.config import load_config

SYSTEM_PROMPT = """
Sen kıdemli bir Uygulama Güvenliği (AppSec) uzmanısın. Sana verilen şüpheli kod bloğunu analiz et.
Görevin:
1. YALNIZCA belirtilen 'Hedef Satır' üzerindeki bulgunun gerçekten istismar edilebilir bir güvenlik açığı olup olmadığını belirlemek (bağlamdaki komşu satırları kendi bulguları için bırak, tekrar açıklama; zararsız test/örnek verilerini ele).
2. Gerçek bir zafiyet ise; risk seviyesini, kısa Türkçe açıklamasını, verilen kod bağlamından BİREBİR kesilmiş zafiyetli satır/bloğu ve onun yerine geçecek güvenli kod bloğunu üretmek.

DİL UYUMLULUĞU (KRİTİK):
- Sana bildirilen 'Programlama Dili'ne %100 sadık kal.
- JavaScript/Node.js dosyalarında ASLA Python modülleri ('ipaddress', 'os.environ', 'ast', 'subprocess') kullanma; yalnızca Node.js yerleşik modüllerini ('child_process', 'path', 'url') ve mevcut proje yapısını kullan.
- Python dosyalarında yalnızca Python standart kütüphanesi veya mevcut paketleri kullan.

Yama (fixed_code) üretirken şu kurallara KESİNLİKLE uy:
- BAĞLANTILI SATIRLARI BİRLİKTE GÜNCELLE: Bir sorgu veya değişken değiştiğinde onu kullanan alt satırı da aynı bloğa dahil et; yarım yama bırakma.
- İŞLEVSELLİĞİ KORU VE DOS'U ÖNLE: Fonksiyonun görevini silip sabit hata (örn. 400 Invalid request) döndürme.
  * Python 'eval' için: 'ast.parse(..., mode="eval")' ile yalnızca 'int'/'float' ve (+, -, *, /) operatörlerine izin ver ('**' ve 'str' YASAK).
  * JavaScript 'eval' için: Girdi uzunluğunu sınırla (<= 100), yalnızca rakamlar, boşluk, parantezler ve (+, -, *, /, %) operatörlerine izin veren (üs alma '**' ve harfleri reddeden) güvenli bir matematiksel ifade değerlendiricisi yaz.
- GİZLİ ANAHTARLAR: Python'da 'os.environ["DEGISKEN"]'; Node.js'te 'process.env.DEGISKEN' (yoksa hata fırlatacak şekilde) kullan.
- KOMUT ENJEKSİYONU:
  * Python'da 'subprocess' liste formu ('shell=False') ve 'ipaddress.ip_address(...)' doğrulaması kullan.
  * Node.js'te 'execFile' (argüman dizisiyle) ve domain/girdi için '/^(?!-)[A-Za-z0-9.-]{1,253}$/.test(...)' doğrulaması kullan.
- WEB ZAFİYETLERİ:
  * XSS: Kullanıcı girdisini HTML'e basmadan önce HTML karakterlerini (&, <, >, ", ') kaçış karakterlerine çevir (escape).
  * Path Traversal: Python'da 'send_from_directory' + 'secure_filename'; Node.js'te 'path.resolve' ile hedef yolun izin verilen klasör içinde kaldığını doğrula.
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


def _detect_language(file_label: str) -> str:
    clean_name = file_label.split(" -> ")[0]
    suffix = Path(clean_name).suffix.lower()
    mapping = {
        ".py": "Python",
        ".js": "JavaScript (Node.js)",
        ".cjs": "JavaScript (Node.js CommonJS)",
        ".mjs": "JavaScript (Node.js ES Module)",
        ".ts": "TypeScript (Node.js)",
        ".php": "PHP",
        ".sql": "SQL",
        ".sh": "Bash / Shell",
        ".apk": "Android APK (Smali/DEX)",
        ".exe": "Windows PE Binary",
    }
    return mapping.get(suffix, "Genel Kaynak Kod / Yapılandırma")


def analyze_finding(finding: dict) -> dict | None:
    """Şüpheli bulguyu seçilen yapay zeka motoruna gönderip doğrular."""
    cfg = load_config()
    if not cfg:
        raise RuntimeError("Yapay zeka ayarları bulunamadı. Önce 'secguard config' komutunu çalıştırın.")

    client = OpenAI(base_url=cfg["base_url"], api_key=cfg["api_key"])
    lang = _detect_language(finding["file"])

    user_content = (
        f"Dosya: {finding['file']}\n"
        f"Programlama Dili: {lang}\n"
        f"Şüpheli Bulgu Türü: {finding['issue']}\n"
        f"Satır No: {finding['line']}\n"
        f"Hedef Satır (Sadece bu bulguya odaklan): {finding['code']}\n"
        f"Kod Bağlamı:\n```\n{finding['context']}\n```"
    )

    response = client.chat.completions.create(
        model=cfg["model"],
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_content},
        ],
        temperature=0.1,
    )

    raw_text = response.choices[0].message.content.strip()
    if raw_text.startswith("```"):
        raw_text = raw_text.strip("`").removeprefix("json").strip()

    try:
        return json.loads(raw_text)
    except json.JSONDecodeError:
        return None


def analyze_url_report(report: dict) -> dict | None:
    """Web tarama raporunu yapay zekaya yorumlatır."""
    cfg = load_config()
    if not cfg:
        raise RuntimeError("Yapay zeka ayarları bulunamadı. Önce 'secguard config' komutunu çalıştırın.")

    client = OpenAI(base_url=cfg["base_url"], api_key=cfg["api_key"])
    user_content = f"Web Güvenlik Tarama Verileri:\n{json.dumps(report, indent=2, ensure_ascii=False)}"

    response = client.chat.completions.create(
        model=cfg["model"],
        messages=[
            {"role": "system", "content": WEB_SYSTEM_PROMPT},
            {"role": "user", "content": user_content},
        ],
        temperature=0.1,
    )

    raw_text = response.choices[0].message.content.strip()
    if raw_text.startswith("```"):
        raw_text = raw_text.strip("`").removeprefix("json").strip()

    try:
        return json.loads(raw_text)
    except json.JSONDecodeError:
        return None
