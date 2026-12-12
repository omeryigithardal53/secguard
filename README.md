# SecGuard

SecGuard, kaynak kodu ve altyapı yapılandırmalarını güvenlik açıklarına karşı tarayan, AI destekli bir SAST aracıdır. Statik tarama aday bulguları belirler; isteğe bağlı AI triyajı bunları doğrular, yanlış pozitifleri ayıklar ve güvenli düzeltme önerileri üretir.

## Öne çıkan özellikler

### Çok dilli statik analiz ve taint takibi

- **Python:** AST tabanlı analiz; dosyalar arası veri akışı, sınıf öznitelikleri üzerinden taint takibi ve sanitizer tanıma.
- **JavaScript/TypeScript, PHP ve C:** Tree-sitter tabanlı statik analiz ve taint takibi.
- **Cross-file PHP and C taint analysis:** Resolves relative PHP include/require files and C local-header declarations to implementations, tracking tainted arguments and returned values into command, SQL, file-inclusion, buffer, and format-string sinks. Findings include multi-step SARIF `threadFlows` and call-chain metadata; shell escaping, numeric conversion, parameter binding, and recognized C allow-list guards are considered.
- **SARIF:** SARIF 2.1.0 raporları; desteklenen taint bulgularında kaynaktan riskli kullanıma `codeFlow` adımları.
- SQL injection, komut enjeksiyonu, güvensiz eval/deserialization, path traversal ve benzeri yaygın riskler için tespitler.

### Uygulama ve altyapı güvenliği

- GitHub Actions iş akışlarında workflow injection tespiti.
- Kubernetes manifestlerinde güvensiz Pod security context tespiti.
- Dockerfile ve Docker Compose yapılandırmalarında güvenlik kontrolleri.
- Terraform `.tf` checks for public S3 ACLs, unrestricted inbound security-group rules on sensitive or all ports, and unencrypted storage/RDS resources.
- Depoda bulunan `.pre-commit-hooks.yaml` ile değişen kodu pre-commit sırasında tarama.

### Hızlı ve CI/CD odaklı tarama

- `.secguard-cache.json` ile statik sonuçları ve AI kararlarını önbelleğe alma; birden fazla dosyayı paralel tarama. `--no-cache` ile önbellek devre dışı bırakılabilir.
- `--diff` ile yalnızca Git üzerinde değişen dosya ve satırları tarama.
- `--baseline` ile bilinen bulguları gizleme; `--update-baseline` ile bulguları `.secguard-baseline.json` dosyasına kaydetme.
- Inline finding suppressions support `# secguard: ignore` and `// secguard: ignore`, including scopes such as `# secguard: ignore[CWE-78]` or `// secguard: ignore[sql-injection]`; suppressed counts are available in scan statistics.
- `--cwe CWE-78,CWE-89` and `--exclude-cwe CWE-79` filter findings by normalized CWE identifiers.
- `.secguard.yml` üzerinden özel kurallar, sanitizer adları ve tarama dışı yolları yapılandırma.
- `--fail-on` ile belirlenen önem düzeyinde veya üzerindeki bulgular için CI sürecini başarısız kılma.
- `--format html -o rapor.html` ile bağımsız, tek dosyalık HTML raporu oluşturma. Ayrıca `table`, `json`, `sarif`, `text` ve `md` biçimleri desteklenir.

## Kurulum

### Kaynaktan

```bash
git clone https://github.com/omeryigithardal53/secguard.git
cd secguard
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

### pip veya pipx ile

```bash
pip install secguard-cli
# veya
pipx install secguard-cli
```

## Kullanım

```bash
# AI sağlayıcısını yapılandır
secguard config

# Bir dosyayı veya projeyi tara
secguard scan path/to/project

# Yalnızca statik tarama yap
secguard scan . --no-ai --no-deps

# Değişen dosya ve satırları tara (varsayılan karşılaştırma noktası HEAD)
secguard scan . --diff

# Önce mevcut bulgularla baseline oluştur, sonraki taramalarda uygula
secguard scan . --update-baseline .secguard-baseline.json
secguard scan . --baseline .secguard-baseline.json

# CI için önem eşiği uygula ve SARIF raporu kaydet
secguard scan . --fail-on high --format sarif -o secguard-results.sarif

# CWE kimliklerine göre sonuçları filtrele
secguard scan . --cwe CWE-78,CWE-89 --exclude-cwe CWE-89

# Tek dosyalık HTML rapor üret
secguard scan . --format html -o secguard-report.html

# Load one or more custom regex rule files
secguard scan . --rules rules/security.yml --rules rules/compliance.yml

# Önerilen yamaları göster; --apply ile uygula
secguard fix path/to/file.py
secguard fix path/to/project --export-patch fixes.patch
secguard fix path/to/file.py --apply --verify-tests
```

`--diff` ve `.pre-commit-hooks.yaml` entegrasyonu, ön kontrolde yalnızca değişen Git satırlarını AI ve bağımlılık taramasını çalıştırmadan inceleyebilir.

## Project configuration

Customize scan behavior with `.secguard.yml` or `.secguard.yaml` in the target
directory. A different file can be selected with `--config path/to/config.yml`:

```yaml
max_file_size: 1048576
workers: 4
exclude_paths:
  - "vendor/**"
min_severity: MEDIUM
no_ai: false
custom_sanitizers:
  - clean_input
custom_rules:
  - id: project-marker
    pattern: "INTERNAL_TOKEN_[A-Z]+"
    issue: "Project-specific token"
    severity: HIGH
```

- CLI options override project settings, which override built-in defaults.
- `max_file_size`: Maximum source file size in bytes; use `0` to disable the limit.
- `workers`: Number of parallel file-scanning workers.
- `exclude_paths`: Additional paths or glob patterns to skip.
- `min_severity`: Minimum reported finding severity: `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`.
- `no_ai`: Set to `true` to disable AI verification by default.
- `rules_file`: One rules-file path or a list of paths; relative paths are based on the project configuration file.
- `custom_sanitizers`: Sanitizer function names considered safe in this project.
- `custom_rules`: Rules with an `id`, regular-expression `pattern`, finding `issue`, and `severity`.

Custom rule files use a top-level `rules` list. Each rule requires `id`,
`message`, `severity`, and a regular-expression `pattern`; `cwe`, `languages`,
and `fix_hint` are optional. An empty `languages` list applies the rule to all
scanned text files.

```yaml
rules:
  - id: custom-weak-cipher
    message: Insecure DES cipher usage detected
    severity: HIGH
    cwe: CWE-327
    languages: [python, javascript]
    pattern: "\\bDES\\.new\\("
    fix_hint: Use AES-GCM instead of DES.
```

## AI triyajı ve otomatik düzeltme

AI, statik analiz bulgularını dosya bazında değerlendirerek gerçek açıklıkları doğrular, yanlış pozitifleri eler ve düzeltme önerileri üretir. `secguard config` ile desteklenen AI sağlayıcısını ayarlayın; yerel Ollama kullanımı için taramaya `--local` ekleyin. `--no-ai` yalnızca statik taramayı çalıştırır.

`secguard fix` shows proposed patches as a diff by default. `--export-patch fixes.patch` writes applicable patches to a unified diff compatible with `git apply`; without `--apply`, source files remain unchanged. `--apply` applies patches, and `--verify-tests` runs pytest afterward and rolls back changes if tests fail.

## Lisans

MIT lisansı. Ayrıntılar için [LICENSE](LICENSE) dosyasına bakın.
