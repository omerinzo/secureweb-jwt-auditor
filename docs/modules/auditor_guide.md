# JWT Security Auditor - User & Module Guide
# JWT Güvenlik Denetleyicisi - Kullanıcı ve Modül Kılavuzu

## Purpose / Amaç
**EN:** This module provides a Python-based static token auditor that decodes and reviews JSON Web Tokens (JWT) for critical configuration issues and cryptographic signature flaws.
**TR:** Bu modül, JSON Web Token'larını (JWT) kritik yapılandırma sorunları ve kriptografik imza kusurları açısından çözen ve inceleyen Python tabanlı statik bir token denetleyicisi sağlar.

---

## Key Features / Temel Özellikler

1. **Algorithm "none" Check:** Identifies whether the token relies on the `none` algorithm to bypass cryptographic signature validation.
2. **Signature Brute-Forcing:** Recomputes HMAC signatures using a wordlist of 100+ common default/weak secrets to verify key strength.
3. **Expiration Review:** Checks for the presence of the `exp` claim, expired states, or excessively long lifespans (> 7 days).
4. **Sensitive Information Leaks:** Scans the payload claims for critical keys (e.g. `password`, `hash`, `ssn`, credentials).
5. **Multi-Format Reporting:** Generates Markdown logs matching course templates, interactive HTML dashboards, and structured JSON files.

---

## Usage / Kullanım

### Running locally / Yerel Çalıştırma
Analyze a token stored inside a file:
Bir dosyada kayıtlı tokenı inceleyin:

```bash
python src/jwt_auditor.py --token samples/token_weak_secret.txt --output reports/weak_secret_report
```

Analyze a raw token string directly:
Doğrudan bir token metnini inceleyin:

```bash
python src/jwt_auditor.py --raw <YOUR_RAW_JWT_TOKEN> --output reports/raw_token_report
```

### CLI Arguments / Parametreler
- `--token` (Optional): Path to the text file containing the raw token.
- `--raw` (Optional): Raw JWT token string directly.
- `--output` (Required): Output filename prefix for reports.

---

## Risk Score Calculation / Risk Skoru Hesaplaması

The risk score (0-100) aggregates the severity of all violations:
Zafiyet risk skoru (0-100) aşağıdaki ağırlıklara göre hesaplanır:

- **Algorithm "none" Allowed:** +45 points
- **Weak Secret Key Crackable:** +50 points
- **Missing Expiration Claim (`exp`):** +15 points
- **Sensitive Key Leakage in Payload:** +25 points
- **Token is Expired:** +10 points
- **Long-lived Token (> 7 days):** +10 points

The maximum cap is 100. The final security score shown in reports is computed as `100 - Risk Score`.
