# SecGuard — AI-Assisted SAST CLI Tool

![Version](https://img.shields.io/badge/version-1.0.0-blue)
![Python](https://img.shields.io/badge/python-3.10%2B-green)
![Tests](https://img.shields.io/badge/tests-104%20passed-brightgreen)

**SecGuard**, yazılım projelerinin kaynak kodlarını ve yapılandırma dosyalarını üretim ortamına çıkmadan tarayarak güvenlik zafiyetlerini tespit eden, yanlış alarmları eleyen ve doğrulamalı güvenli kod yamaları üreten komut satırı tabanlı statik kod güvenliği (SAST) aracıdır.

## Öne Çıkan Özellikler

* **Çok Dilli Statik Analiz:** Python, JavaScript/TypeScript, PHP, C ve Dockerfile hedeflerinde 15+ OWASP Top 10 zafiyet kategorisini (SQLi, Command Injection, SSTI, Path Traversal, SSRF, XXE, Deserialization, Hardcoded Secrets vb.) tespit eder.
* **Gelişmiş Python AST ve Veri Akışı Analizi:** Sabit string katlama (*constant folding*), sözlük/değişken çözümleme (`**kwargs`) ve dolaylı veri akışı (*taint tracking*) ile gizlenmiş çağrıları yakalarken güvenli kalıpları ayırt eder.
* **Toplu (Batch) LLM Triyajı ve Otomatik Failover:** Aynı dosyadaki bulguları tek istekte gruplayarak analiz eder; Groq API hız limitlerinde otomatik olarak yedek modele veya yerel **Ollama** modellerine geçiş yapar.
* **Doğrulamalı Otomatik Yama ve Rollback:** Üretilen güvenli kod yamalarını dosyaya aşağıdan yukarıya tek geçişte uygular; sözdizimi veya test hatası oluşursa değişikliği otomatik geri alır (*rollback*).
* **DevSecOps ve CI/CD Entegrasyonu:** Git commit geçmişinde sızdırılmış gizli anahtar taraması, `--fail-on` önem eşiği kontrolü, bağımlılık zafiyet denetimi ve GitHub Security uyumlu **SARIF v2.1.0** raporlaması sunar.

## Kurulum

### Seçenek 1: Tek Satır Hızlı Kurulum (Linux / macOS)
Sanal ortam açmadan doğrudan global `secguard` komutunu kurar:

```bash
curl -sSL [https://raw.githubusercontent.com/omeryigithardal53/secguard/main/install.sh](https://raw.githubusercontent.com/omeryigithardal53/secguard/main/install.sh) | bash
```

### Seçenek 2: `pipx` ile Doğrudan GitHub Kurulumu (Önerilen)

```bash
pipx install git+[https://github.com/omeryigithardal53/secguard.git](https://github.com/omeryigithardal53/secguard.git)
```

### Seçenek 3: Geliştirici Kurulumu (Kaynak Koddan)

```bash
git clone [https://github.com/omeryigithardal53/secguard.git](https://github.com/omeryigithardal53/secguard.git)
cd secguard
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

## Yapılandırma ve Kullanım

```bash
# API anahtarını (Groq) veya yerel Ollama sağlayıcısını yapılandır
secguard config

# Bir dosyayı veya proje dizinini tara
secguard scan path/to/project

# Bulunan açıklar için güvenli yamaları incele ve uygula
secguard fix path/to/file.py --apply

# CI/CD hattında HIGH ve üzeri bulgularda süreci durdur + SARIF raporu üret
secguard scan . --fail-on high --format sarif -o secguard-results.sarif

# Git commit geçmişindeki sızdırılmış anahtarları tara
secguard scan . --git-history
```

## Doğrulama ve Testler

Statik analiz kuralları, dolaylı veri akışı senaryoları, yanlış pozitif korumaları, yama geri alma mekanizması ve CI/CD çıktılarını kapsayan **104 otomatik test** ile doğrulanmıştır:

```bash
pytest -v
```

## Geliştirici ve Lisans

* **Geliştirici:** Ömer Yiğit Hardal ([@omeryigithardal53](https://github.com/omeryigithardal53))
* **Lisans:** MIT License — Telif bildirimi için `LICENSE` dosyasına bakın.
