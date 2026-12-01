# SecGuard

SecGuard, kaynak kodu ve altyapı yapılandırmalarını güvenlik açıklarına karşı tarayan, AI destekli bir SAST aracıdır. Statik tarama aday bulguları belirler; isteğe bağlı AI triyajı bunları doğrular, yanlış pozitifleri ayıklar ve güvenli düzeltme önerileri üretir.

## Öne çıkan özellikler

### Çok dilli statik analiz ve taint takibi

- **Python:** AST tabanlı analiz; dosyalar arası veri akışı, sınıf öznitelikleri üzerinden taint takibi ve sanitizer tanıma.
- **JavaScript/TypeScript, PHP ve C:** Tree-sitter tabanlı statik analiz ve taint takibi.
- **SARIF:** SARIF 2.1.0 raporları; desteklenen taint bulgularında kaynaktan riskli kullanıma `codeFlow` adımları.
- SQL injection, komut enjeksiyonu, güvensiz eval/deserialization, path traversal ve benzeri yaygın riskler için tespitler.

### Uygulama ve altyapı güvenliği

- GitHub Actions iş akışlarında workflow injection tespiti.
- Kubernetes manifestlerinde güvensiz Pod security context tespiti.
- Dockerfile ve Docker Compose yapılandırmalarında güvenlik kontrolleri.
- Depoda bulunan `.pre-commit-hooks.yaml` ile değişen kodu pre-commit sırasında tarama.

### Hızlı ve CI/CD odaklı tarama

- `.secguard-cache.json` ile statik sonuçları ve AI kararlarını önbelleğe alma; birden fazla dosyayı paralel tarama. `--no-cache` ile önbellek devre dışı bırakılabilir.
- `--diff` ile yalnızca Git üzerinde değişen dosya ve satırları tarama.
- `--baseline` ile bilinen bulguları gizleme; `--update-baseline` ile bulguları `.secguard-baseline.json` dosyasına kaydetme.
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

# Tek dosyalık HTML rapor üret
secguard scan . --format html -o secguard-report.html

# Önerilen yamaları göster; --apply ile uygula
secguard fix path/to/file.py
secguard fix path/to/file.py --apply --verify-tests
```

`--diff` ve `.pre-commit-hooks.yaml` entegrasyonu, ön kontrolde yalnızca değişen Git satırlarını AI ve bağımlılık taramasını çalıştırmadan inceleyebilir.

## Proje yapılandırması

Proje kökündeki `.secguard.yml` dosyasıyla tarama davranışını özelleştirin:

```yaml
exclude_paths:
  - "vendor/**"
custom_sanitizers:
  - clean_input
custom_rules:
  - id: project-marker
    pattern: "INTERNAL_TOKEN_[A-Z]+"
    issue: "Project-specific token"
    severity: HIGH
```

- `exclude_paths`: Taramadan çıkarılacak yollar veya glob desenleri.
- `custom_sanitizers`: Projede güvenli kabul edilen sanitizer fonksiyon adları.
- `custom_rules`: `id`, düzenli ifade `pattern`, bulgu adı `issue` ve `severity` alanlarını içeren kurallar.

## AI triyajı ve otomatik düzeltme

AI, statik analiz bulgularını dosya bazında değerlendirerek gerçek açıklıkları doğrular, yanlış pozitifleri eler ve düzeltme önerileri üretir. `secguard config` ile desteklenen AI sağlayıcısını ayarlayın; yerel Ollama kullanımı için taramaya `--local` ekleyin. `--no-ai` yalnızca statik taramayı çalıştırır.

`secguard fix` yamaları varsayılan olarak önce diff olarak gösterir. `--apply` uygulamayı etkinleştirir; `--verify-tests` uygulamadan sonra pytest çalıştırır ve testler başarısız olursa değişiklikleri geri alır.

## Lisans

MIT lisansı. Ayrıntılar için [LICENSE](LICENSE) dosyasına bakın.
