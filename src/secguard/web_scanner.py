from urllib.parse import urlparse, urljoin
import httpx

SECURITY_HEADERS = {
    "Strict-Transport-Security": "HSTS eksik (HTTPS zorlaması yok, araya girme/MITM riski)",
    "Content-Security-Policy": "CSP eksik (XSS ve zararlı script enjeksiyonuna karşı korumasız)",
    "X-Frame-Options": "X-Frame-Options eksik (Clickjacking saldırılarına açık)",
    "X-Content-Type-Options": "X-Content-Type-Options eksik (MIME-sniffing riski)",
    "Referrer-Policy": "Referrer-Policy eksik (Hassas URL parametreleri sızabilir)",
}

SENSITIVE_PATHS = ["/.env", "/.git/HEAD"]


def normalize_url(raw_url: str) -> str:
    """Kullanıcı http/https yazmadıysa otomatik https:// ekler."""
    raw_url = raw_url.strip()
    if not raw_url.startswith(("http://", "https://")):
        return f"https://{raw_url}"
    return raw_url


def scan_url(raw_url: str) -> dict:
    """Hedef URL üzerinde yönlendirme, SSL, başlık ve hassas dosya taraması yapar."""
    target_url = normalize_url(raw_url)
    report = {
        "target": target_url,
        "final_url": target_url,
        "status_code": None,
        "ssl_valid": True,
        "redirects": [],
        "missing_headers": [],
        "info_leaks": [],
        "exposed_files": [],
    }

    try:
        with httpx.Client(follow_redirects=True, timeout=10.0) as client:
            response = client.get(target_url)
            report["final_url"] = str(response.url)
            report["status_code"] = response.status_code

            if response.history:
                report["redirects"] = [str(r.url) for r in response.history] + [str(response.url)]

            if urlparse(report["final_url"]).scheme != "https":
                report["ssl_valid"] = False

            headers = {k.lower(): v for k, v in response.headers.items()}

            for header, desc in SECURITY_HEADERS.items():
                if header.lower() not in headers:
                    report["missing_headers"].append(desc)

            for leak_header in ("server", "x-powered-by"):
                if leak_header in headers:
                    report["info_leaks"].append(f"{leak_header.upper()}: {headers[leak_header]}")

            base_origin = f"{urlparse(report['final_url']).scheme}://{urlparse(report['final_url']).netloc}"
            for path in SENSITIVE_PATHS:
                probe_url = urljoin(base_origin, path)
                probe_resp = client.get(probe_url)
                if probe_resp.status_code == 200:
                    body = probe_resp.text[:200]
                    if "<html" not in body.lower() and ("=" in body or "ref:" in body):
                        report["exposed_files"].append(probe_url)

    except httpx.ConnectError as e:
        if "SSL" in str(e) or "CERTIFICATE" in str(e).upper():
            report["ssl_valid"] = False
            report["missing_headers"].append("SSL/TLS sertifikası geçersiz veya süresi dolmuş!")
        else:
            raise ConnectionError(f"Hedef adrese bağlanılamadı: {target_url}")
    except httpx.RequestError as e:
        raise ConnectionError(f"İstek hatası: {e}")

    return report
