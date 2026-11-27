# secguard Geliştirme Kuralları
- Mimariyi koru: `scanner.py` (AST/statik ön tarama), `ai_engine.py` (LLM triyaj ve doğrulama), `patcher.py` (AST doğrulamalı güvenli yama), `cli.py` (CLI arayüzü).
- Mevcut çalışan AST tespit kurallarını ve `patcher.py` içindeki `NameError` geri alma mantığını açıkça istenmedikçe değiştirme.
- Yeni özellik eklerken yalnızca ilgili modüllere dokun ve her özellik için `tests/` altında API çağrısı yapmayan (mock) `pytest` testleri yaz.
- Kullanıcıya dönük açıklamaları ve CLI çıktılarını Türkçe tut.
