# ShadowRecon OSINT Toolkit

Toolkit Python berbasis CLI untuk Open Source Intelligence (OSINT), reconnaissance pasif, dan analisis keamanan konfigurasi terhadap domain, IP address, URL, dan email domain yang dimiliki atau memiliki izin resmi untuk diuji.

## Fitur Utama

1. **IP Intelligence** (`modules/ip_intel.py`): Validasi IPv4/IPv6, geolocation, ASN, ISP, Reverse DNS, dan reputasi (AbuseIPDB jika `ABUSEIPDB_API_KEY` tersedia).
2. **Domain Intelligence** (`modules/domain_intel.py`): WHOIS lookup, registrar, tanggal pembuatan/kedaluwarsa, nameservers, DNS records, dan Reverse DNS.
3. **DNS Lookup** (`modules/dns_lookup.py`): Query record `A`, `AAAA`, `MX`, `NS`, `TXT`, `CNAME`, `SOA`, serta `PTR`.
4. **Subdomain Enumeration** (`modules/subdomain.py`): Pengumpulan pasif via Certificate Transparency (`crt.sh`), verifikasi resolusi DNS, deduplikasi, dan penyimpanan ke file.
5. **Port Scanner** (`modules/port_scanner.py`): TCP connect check pada port umum dengan timeout, rate limiting, dan konfirmasi izin target.
6. **HTTP Analyzer** (`modules/http_analyzer.py`): Status code, headers, HTTP methods, redirects, security headers, cookie flags, `robots.txt`, dan `sitemap.xml`.
7. **Technology Detection** (`modules/tech_detector.py`): Fingerprinting pasif web server, CMS, framework, bahasa pemrograman, JS libraries, dan CDN.
8. **SSL/TLS Analyzer** (`modules/ssl_analyzer.py`): Issuer, tanggal kedaluwarsa, Subject Alternative Names (SAN), versi TLS, dan validitas sertifikat.
9. **Email Domain Intelligence** (`modules/email_intel.py`): Validasi format email, MX, SPF, DKIM (selector umum), dan DMARC.
10. **URL Analyzer** (`modules/url_analyzer.py`): Validasi URL, domain extraction, query parameter analysis, deteksi indikator phishing, dan redirect chain.
11. **Full Reconnaissance** (`core/scanner.py`): Eksekusi 10 tahap berurutan dengan progress bar dan fault-tolerance.
12. **Report Generator** (`core/reporter.py`): Ekspor laporan ke `JSON`, `TXT`, dan `HTML` (Jinja2) lengkap dengan tingkat risiko dan rekomendasi.

## Instalasi

```bash
git clone https://github.com/yrnzyx/shadowrecon.git
cd shadowrecon
python -m venv venv
```

**Windows 11:**
```powershell
venv\Scripts\activate
```

**Linux / Kali Linux:**
```bash
source venv/bin/activate
```

**Install dependensi:**
```bash
pip install -r requirements.txt
```

## Menjalankan Aplikasi

Mode interaktif:
```bash
python main.py
```

Mode CLI langsung:
```bash
python main.py --target example.com --full-recon
python main.py --target example.com --module ssl
```

## Menjalankan Unit Test

```bash
python -m pytest -v
```

## Batasan Etika & Keamanan

Gunakan toolkit ini hanya pada aset milik sendiri atau target yang memiliki izin tertulis/resmi untuk pengujian.
