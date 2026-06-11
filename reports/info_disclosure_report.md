# Web Güvenlik Denetim Raporu — Ömer Yiğit Sürücü

## Hedef / Target
- URL: `JWT Token Analysis`
- Tarih / Date: `2026-06-11 22:06:18`
- Test Araçları / Tools: Python JWT Security Auditor

## OWASP Top 10 Uyumluluk / Compliance

| # | Kategori | Durum | Açıklama |
|---|----------|-------|----------|
| A01 | Broken Access Control | ✅ Güvenli | Yetki veya imza kontrolleri |
| A02 | Cryptographic Failures | ✅ Güvenli | Zayıf imza anahtarları / Şifreleme |
| A04 | Insecure Design | ✅ Güvenli | İmzasız token kabulü |
| A09 | Logging Failures | ⚠️ Riskli | Başarısız oturum izleme eksiklikleri |

## Bulgular / Findings

### [Yüksek] Sensitive Information Leak in Payload
- Risk: The token payload leaks confidential data: password: 'SuperSecurePassword123!', password: 'SuperSecurePassword123!'. Anyone can read base64 payloads without the signing key.
TR: Token payload'ı gizli verileri ifşa ediyor: password: 'SuperSecurePassword123!', password: 'SuperSecurePassword123!'. Herkes imza anahtarı olmadan base64 verilerini okuyabilir.
- Öneri / Remediation: Do not store passwords, hashes, keys, or private user details inside JWT. Store them on the server and use simple session/user identifiers instead.

## Güvenlik Puanı / Security Score: 75/100
*(100 tam puan üzerinden zafiyet ağırlıkları düşülerek hesaplanmıştır)*
