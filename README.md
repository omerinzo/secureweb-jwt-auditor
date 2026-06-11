<div align="center">
  <a href="https://istinye.edu.tr">
    <img src="https://istinye.edu.tr/sites/default/files/inline-images/isu_logo_tr_0.png" alt="Istinye University" width="180"/>
  </a>

  # JWT Security Audit Tool / JWT Güvenlik Denetim Aracı

  ![GitHub](https://img.shields.io/badge/GitHub-Private-red?style=flat-square&logo=github)
  ![Language](https://img.shields.io/badge/Language-Python-blue?style=flat-square&logo=python)
  ![Status](https://img.shields.io/badge/Status-Completed-green?style=flat-square)
  ![Course](https://img.shields.io/badge/Course-BGT208-purple?style=flat-square)
  ![License](https://img.shields.io/badge/License-Educational-green?style=flat-square)
</div>

---

## 🎓 Instructor / Danışman

| | |
|---|---|
| **Name / Ad** | Keyvan Arasteh |
| **GitHub** | [@keyvanarasteh](https://github.com/keyvanarasteh) |
| **Email** | [keyvan.arasteh@istinye.edu.tr](mailto:keyvan.arasteh@istinye.edu.tr) |
| **LinkedIn** | [keyvanarasteh](https://www.linkedin.com/in/keyvanarasteh/) |
| **Website** | [qline.tech](https://qline.tech) |

---

## 👤 Student / Öğrenci

| | |
|---|---|
| **Name / Ad Soyad** | Ömer Yiğit Sürücü |
| **Student ID / Öğrenci No** | `2420191034` |

---

## 📚 Course Information / Ders Bilgileri

| | |
|---|---|
| **Course Name / Ders Adı** | Secure Web Development / Güvenli Web Yazılımı Geliştirme |
| **Course Code / Ders Kodu** | BGT208 |
| **Credits / Kredi** | 3 ECTS |
| **Semester / Dönem** | 2025-2026 Spring / 2025-2026 Bahar |
| **Institution / Üniversite** | [Istinye University](https://istinye.edu.tr) |

---

## 📋 Project Overview / Proje Özeti

**EN:** JWT Security Audit Tool is an offline security scanning tool designed to verify JSON Web Tokens (JWT) for common design and configuration vulnerabilities. Built with standard Python libraries (without third-party token helpers), the tool decodes headers and payloads, attempts cryptographic signature brute-forcing against weak secrets, checks for the "none" algorithm bypass vulnerability, reviews expiration times, identifies sensitive information disclosure in public claims, and flags algorithm confusion. It produces structured HTML dashboards, Markdown logs, and JSON outputs.

**TR:** JWT Güvenlik Denetim Aracı, JSON Web Token'larını (JWT) yaygın tasarım ve yapılandırma zafiyetlerine karşı inceleyen çevrimdışı bir denetim aracıdır. Üçüncü taraf kütüphane bağımlılığı olmadan saf Python ile geliştirilmiştir. Başlık ve taşıma verisini (payload) çözümler, zayıf şifrelere karşı kriptografik imza kırma (brute-force) denemeleri yapar, imza atlatmaya izin veren "none" algoritmasını tespit eder, son kullanma sürelerini denetler, açık verilerdeki gizli bilgi sızıntılarını ve algoritma karmaşası zafiyetlerini raporlar. Görsel HTML panoları, Markdown raporları ve JSON çıktıları üretir.

---

## 🗂 Repository Structure / Repo Yapısı

```
.
├── README.md
├── ROADMAP.md
├── Dockerfile
├── docker-compose.yml
├── .env.example
├── .gitignore
├── docs/
│   ├── modules/
│   │   └── auditor_guide.md
│   ├── research/
│   │   ├── jwt_security.md
│   │   └── 50-steps.md
│   └── references/
├── samples/
│   ├── token_none_alg.txt
│   ├── token_weak_secret.txt
│   ├── token_expired.txt
│   ├── token_info_disclosure.txt
│   └── token_secure.txt
└── src/
    ├── jwt_auditor.py
    └── secrets_db.py
```

---

## 🚀 Getting Started / Kurulum

### Prerequisites / Gereksinimler
- Python 3.10+ or Docker

### Option 1: Running with local Python / Yerel Python ile Çalıştırma
```bash
# Clone the repository / Depoyu kopyalayın
git clone https://github.com/omerinzo/android-manifest-auditor # Replace with new repo link later if desired
cd secureweb-jwt-auditor

# Run the auditor on a sample / Örnek üzerinde denetçiyi çalıştırın
python src/jwt_auditor.py --token samples/token_weak_secret.txt --output reports/weak_secret_report
```

### Option 2: Running with Docker / Docker ile Çalıştırma
```bash
# Start container and generate reports / Konteyneri başlatın ve raporları üretin
docker-compose up --build
```
*Reports will be saved in the `./reports` directory on your host machine.*

---

## 📊 Deliverables / Teslimler

| Item | Status |
|------|--------|
| Safely designed JWT parser & validator CLI (`jwt_auditor.py`) | ✅ |
| Brute-force wordlist for weak secrets (`secrets_db.py`) | ✅ |
| 5 Pre-generated vulnerable and secure JWT tokens for demos | ✅ |
| In-depth research notes on JWT vulnerabilities & mitigations | ✅ |
| 50-step JWT Security learning path | ✅ |
| HTML Dashboard, Markdown, and JSON report generator | ✅ |

---

## 📚 Documentation / Belgeleme

- Tool usage & math details → [`docs/modules/auditor_guide.md`](./docs/modules/auditor_guide.md)
- JWT Security Research → [`docs/research/jwt_security.md`](./docs/research/jwt_security.md)
- 50-Step JWT Security Path → [`docs/research/50-steps.md`](./docs/research/50-steps.md)

---

## 🔗 References / Kaynaklar

- [RFC 7519 - JSON Web Token (JWT) Specification](https://datatracker.ietf.org/doc/html/rfc7519)
- [OWASP JSON Web Token Claims Verification Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html)
- [JWT.io - Interactive Debugger](https://jwt.io)
- [Qline Tech - Instructor Reference](https://qline.tech)
