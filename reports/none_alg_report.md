# Web Güvenlik Denetim Raporu — Ömer Yiğit Sürücü

## Hedef / Target
- URL: `JWT Token Analysis`
- Tarih / Date: `2026-06-11 22:06:18`
- Test Araçları / Tools: Python JWT Security Auditor

## OWASP Top 10 Uyumluluk / Compliance

| # | Kategori | Durum | Açıklama |
|---|----------|-------|----------|
| A01 | Broken Access Control | ❌ Sorunlu | Yetki veya imza kontrolleri |
| A02 | Cryptographic Failures | ✅ Güvenli | Zayıf imza anahtarları / Şifreleme |
| A04 | Insecure Design | ❌ Sorunlu | İmzasız token kabulü |
| A09 | Logging Failures | ⚠️ Riskli | Başarısız oturum izleme eksiklikleri |

## Bulgular / Findings

### [Kritik] Algorithm 'none' Vulnerability Allowed
- Risk: The token uses the 'none' algorithm which disables signature validation. An attacker can modify the payload and bypass authentication entirely.
TR: Token imza doğrulamasını devre dışı bırakan 'none' algoritmasını kullanıyor. Bir saldırgan payload'ı değiştirip kimlik doğrulamayı tamamen atlatabilir.
- Öneri / Remediation: Configure your JWT decoder middleware to reject tokens specifying 'none' or case-insensitive variants in the header, and enforce strict signature verification.

### [Yüksek] Missing Expiration Claim (exp)
- Risk: The token does not specify an expiration time ('exp'). It remains valid indefinitely, allowing stolen tokens to be used forever.
TR: Tokenda son kullanma tarihi ('exp') bulunmuyor. Süresiz olarak geçerli kalır, çalınan tokenların sonsuza kadar kullanılmasına yol açar.
- Öneri / Remediation: Ensure every generated token contains a short-lived 'exp' claim (e.g., 15 minutes to 1 hour).

## Güvenlik Puanı / Security Score: 40/100
*(100 tam puan üzerinden zafiyet ağırlıkları düşülerek hesaplanmıştır)*
