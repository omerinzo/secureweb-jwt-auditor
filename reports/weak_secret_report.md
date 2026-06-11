# Web Güvenlik Denetim Raporu — Ömer Yiğit Sürücü

## Hedef / Target
- URL: `JWT Token Analysis`
- Tarih / Date: `2026-06-11 22:06:18`
- Test Araçları / Tools: Python JWT Security Auditor

## OWASP Top 10 Uyumluluk / Compliance

| # | Kategori | Durum | Açıklama |
|---|----------|-------|----------|
| A01 | Broken Access Control | ❌ Sorunlu | Yetki veya imza kontrolleri |
| A02 | Cryptographic Failures | ❌ Sorunlu | Zayıf imza anahtarları / Şifreleme |
| A04 | Insecure Design | ✅ Güvenli | İmzasız token kabulü |
| A09 | Logging Failures | ⚠️ Riskli | Başarısız oturum izleme eksiklikleri |

## Bulgular / Findings

### [Kritik] Weak Secret Key Brute-Forced: 'secret'
- Risk: The HMAC signature is signed with a weak secret key: 'secret'. Anyone can sign their own tokens and escalate privileges to admin.
TR: HMAC imzası çok zayıf bir anahtar ('secret') ile imzalanmış. Herkes kendi token'ını imzalayarak yönetici haklarına erişebilir.
- Öneri / Remediation: Generate a cryptographically secure, random secret key (at least 256 bits for HS256) and load it from environment variables.

### [Yüksek] Missing Expiration Claim (exp)
- Risk: The token does not specify an expiration time ('exp'). It remains valid indefinitely, allowing stolen tokens to be used forever.
TR: Tokenda son kullanma tarihi ('exp') bulunmuyor. Süresiz olarak geçerli kalır, çalınan tokenların sonsuza kadar kullanılmasına yol açar.
- Öneri / Remediation: Ensure every generated token contains a short-lived 'exp' claim (e.g., 15 minutes to 1 hour).

## Güvenlik Puanı / Security Score: 35/100
*(100 tam puan üzerinden zafiyet ağırlıkları düşülerek hesaplanmıştır)*
