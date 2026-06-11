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

### [Orta] Token is Expired
- Risk: The token expired at timestamp 1420070400 (which was 361134378 seconds ago).
TR: Token 1420070400 zaman damgasında geçerliliğini yitirmiş (361134378 saniye önce).
- Öneri / Remediation: Deny authentication requests using this token. Prompt user to login again.

## Güvenlik Puanı / Security Score: 90/100
*(100 tam puan üzerinden zafiyet ağırlıkları düşülerek hesaplanmıştır)*
