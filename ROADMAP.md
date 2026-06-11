# ROADMAP — JWT Security Audit Tool
# ROADMAP — JWT Güvenlik Denetim Aracı

> Course / Ders: Secure Web Development (BGT208) · Istinye University
> Instructor / Danışman: Keyvan Arasteh
> Student / Öğrenci: Ömer Yiğit Sürücü (2420191034)

---

## Phase 0 / Faz 0: Understand Before You Build / Yazmadan Önce Anla

Before writing a single line of code, I answered these questions:
Tek satır kod yazmadan önce şu soruları yanıtladım:

- **What is the project? / Proje nedir?**
  A CLI tool that decodes JWT tokens and audits them for signature bypass, weak signing keys, expiration logic errors, info disclosure, and algorithm confusion.
- **How does it work? / Nasıl çalışır?**
  It parses JWT strings into three components (Header, Payload, Signature), base64url-decodes the JSON, tests the signature with hmac/sha256 using a wordlist of weak keys, and outputs security alerts.
- **What are the inputs/outputs? / Girdiler/çıktılar neler?**
  - Input: A raw JWT token string (file or command arg).
  - Output: Interactive HTML Dashboard, Markdown logs (instructor template format), and structured JSON.
- **What tools will I use and why? / Hangi araçları kullanacağım ve neden?**
  Python standard library (json, hmac, hashlib, base64) to show raw architectural implementation of cryptographic signature checking, avoiding external libraries for academic evaluation. Docker for execution sanity.

---

## Phase 1 / Faz 1: Research & Investigation / Araştırma ve Keşif

> Folder / Klasör: `docs/research/`

| Topic / Konu | Status / Durum | Notes / Notlar |
|--------------|----------------|----------------|
| JWT Specification & Vulnerability Scenarios | ✅ Completed | Documented none-alg, signature spoofing, and key confusion |
| Common Weak Secrets lists | ✅ Completed | Gathered common development secrets for verification |
| 50-Step JWT Security Path | ✅ Completed | Created learning path mapping token design to defenses |

---

## Phase 2 / Faz 2: Environment Setup / Ortam Kurulumu

- [x] Isolated lab environment (Docker / VM) / İzole lab ortamı
- [x] Tools installed and verified (Python 3.10+) / Araçlar kuruldu ve test edildi
- [x] `.env.example` created / oluşturuldu
- [x] `.gitignore` configured / yapılandırıldı

---

## Phase 3 / Faz 3: Implementation / Uygulama

### Module / Modül: JWT Security Auditor

1. **Step 1 / Adım 1 —** Created `src/secrets_db.py` with 120+ common development secrets for signature checks.
2. **Step 2 / Adım 2 —** Built the base64url-decoder and hmac verification engine in `src/jwt_auditor.py`.
3. **Step 3 / Adım 3 —** Developed tests for expired tokens, sensitive information leak scanner, algorithm checks, and HTML reporting.

---

## Phase 4 / Faz 4: Testing & Reporting / Test ve Raporlama

- [x] Ran tests against target/sample / Hedef/örnek üzerinde testler çalıştırıldı
  - Tested `samples/token_none_alg.txt` -> High Risk (None algorithm)
  - Tested `samples/token_weak_secret.txt` -> Critical Risk (Brute-forced secret)
  - Tested `samples/token_expired.txt` -> Medium Risk (Expired)
  - Tested `samples/token_info_disclosure.txt` -> Medium/High Risk (Credentials in payload)
  - Tested `samples/token_secure.txt` -> Low Risk (Secure baseline)
- [x] Documented all findings with evidence / Tüm bulgular kanıtlarıyla belgelendi
- [x] Wrote final report (Markdown & HTML) / Final raporu yazıldı

---

## Phase 5 / Faz 5: Delivery / Teslim

- [ ] GitHub repository is clean and organized / Repo temiz ve düzenli
- [ ] README.md complete / eksiksiz
- [ ] Docker verified (`docker-compose up`) / doğrulandı
- [ ] Instructor invited as collaborator / Danışman collaborator olarak eklendi → **keyvanarasteh**

---

## What I Learned / Öğrendiklerim

* **Cryptographic Signing vs Encryption:** I reinforced the concept that JWT payloads are signed, not encrypted, meaning anyone can read them unless explicitly encrypted (JWE). Storing passwords in payload is a critical error.
* **Algorithm Manipulation Attacks:** Restricting permitted signing algorithms on the server side is vital to block spoofing attacks.
* **Defensive Key Management:** Signature verification is only as strong as the secret key. Using weak, guessable passwords for HS256 completely breaks web API authentication.
