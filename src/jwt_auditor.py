# -*- coding: utf-8 -*-

import os
import sys
import json
import base64
import hmac
import hashlib
import time
import argparse
from secrets_db import COMMON_SECRETS

def base64url_decode(data):
    # Add base64 padding if missing
    rem = len(data) % 4
    if rem > 0:
        data += '=' * (4 - rem)
    # Replace url-safe characters
    return base64.urlsafe_b64decode(data.encode('utf-8')).decode('utf-8', errors='ignore')

def base64url_decode_bytes(data):
    rem = len(data) % 4
    if rem > 0:
        data += '=' * (4 - rem)
    return base64.urlsafe_b64decode(data.encode('utf-8'))

class JWTAuditor:
    def __init__(self, token_string):
        self.token_string = token_string.strip()
        self.header_raw = ""
        self.payload_raw = ""
        self.signature_raw = ""
        
        self.header = {}
        self.payload = {}
        self.signature_bytes = b""
        
        self.parsed_successfully = False
        self.brute_forced_secret = None
        self.risk_score = 0
        
        # Reports
        self.findings = {
            "critical": [],
            "high": [],
            "medium": [],
            "low": []
        }

    def parse(self):
        try:
            parts = self.token_string.split('.')
            if len(parts) != 3:
                # Some JWTs might be double-dotted or encrypted (JWE). We check standard JWS here.
                print("[-] Invalid JWT structure. Must have exactly 3 parts separated by dots.", file=sys.stderr)
                return False
                
            self.header_raw, self.payload_raw, self.signature_raw = parts
            
            # Decode header and payload
            self.header = json.loads(base64url_decode(self.header_raw))
            self.payload = json.loads(base64url_decode(self.payload_raw))
            self.signature_bytes = base64url_decode_bytes(self.signature_raw)
            
            self.parsed_successfully = True
            
            self._audit_algorithm()
            self._audit_signature()
            self._audit_expiration()
            self._audit_claims()
            self._calculate_risk()
            return True
        except Exception as e:
            print(f"[-] Error decoding JWT token: {str(e)}", file=sys.stderr)
            return False

    def _audit_algorithm(self):
        alg = self.header.get("alg", "None")
        
        # Check 1: Algorithm "none" vulnerability
        if alg.lower() == "none":
            self.findings["critical"].append({
                "title": "Algorithm 'none' Vulnerability Allowed",
                "desc": "The token uses the 'none' algorithm which disables signature validation. An attacker can modify the payload and bypass authentication entirely.\nTR: Token imza doğrulamasını devre dışı bırakan 'none' algoritmasını kullanıyor. Bir saldırgan payload'ı değiştirip kimlik doğrulamayı tamamen atlatabilir.",
                "details": {"header": self.header},
                "remediation": "Configure your JWT decoder middleware to reject tokens specifying 'none' or case-insensitive variants in the header, and enforce strict signature verification."
            })
            
        # Check 2: Algorithm Confusion (Asymmetric vs Symmetric)
        if alg.upper() in ["RS256", "RS384", "RS512", "ES256", "ES384", "ES512"]:
            self.findings["low"].append({
                "title": "Asymmetric Algorithm in Use: " + alg,
                "desc": f"The token uses public-key cryptography ({alg}) which is secure, but verify that the backend doesn't allow verifying it with HMAC using the public key as the secret.\nTR: Token asimetrik kriptografi ({alg}) kullanıyor. Sunucu tarafının bu tokenı, genel anahtarı (public key) HMAC anahtarı olarak kullanarak doğrulamaya izin vermediğinden emin olun.",
                "details": {"alg": alg},
                "remediation": "Enforce strict algorithm checks in code, e.g. explicitly use RSASignature / ECDSA verification APIs and reject HMAC verification requests for asymmetric tokens."
            })

    def _audit_signature(self):
        alg = self.header.get("alg", "").upper()
        if not alg or alg == "NONE":
            return
            
        # We brute-force HS256/384/512 tokens using standard hashlib and hmac
        supported_digests = {
            "HS256": hashlib.sha256,
            "HS384": hashlib.sha384,
            "HS512": hashlib.sha512
        }
        
        if alg in supported_digests:
            digest_mod = supported_digests[alg]
            signing_msg = f"{self.header_raw}.{self.payload_raw}".encode('utf-8')
            
            # Brute-force secrets list
            for secret in COMMON_SECRETS:
                # Compute HMAC signature for the test secret
                computed_sig = hmac.new(secret.encode('utf-8'), msg=signing_msg, digestmod=digest_mod).digest()
                
                # Check match
                if hmac.compare_digest(computed_sig, self.signature_bytes):
                    self.brute_forced_secret = secret
                    self.findings["critical"].append({
                        "title": f"Weak Secret Key Brute-Forced: '{secret}'",
                        "desc": f"The HMAC signature is signed with a weak secret key: '{secret}'. Anyone can sign their own tokens and escalate privileges to admin.\nTR: HMAC imzası çok zayıf bir anahtar ('{secret}') ile imzalanmış. Herkes kendi token'ını imzalayarak yönetici haklarına erişebilir.",
                        "details": {"brute_forced_secret": secret, "algorithm": alg},
                        "remediation": "Generate a cryptographically secure, random secret key (at least 256 bits for HS256) and load it from environment variables."
                    })
                    break

    def _audit_expiration(self):
        exp = self.payload.get("exp")
        iat = self.payload.get("iat")
        now = int(time.time())
        
        # Check 1: Missing expiration
        if not exp:
            self.findings["high"].append({
                "title": "Missing Expiration Claim (exp)",
                "desc": "The token does not specify an expiration time ('exp'). It remains valid indefinitely, allowing stolen tokens to be used forever.\nTR: Tokenda son kullanma tarihi ('exp') bulunmuyor. Süresiz olarak geçerli kalır, çalınan tokenların sonsuza kadar kullanılmasına yol açar.",
                "details": {"payload": self.payload},
                "remediation": "Ensure every generated token contains a short-lived 'exp' claim (e.g., 15 minutes to 1 hour)."
            })
        else:
            # Check 2: Token is expired
            if exp < now:
                self.findings["medium"].append({
                    "title": "Token is Expired",
                    "desc": f"The token expired at timestamp {exp} (which was {now - exp} seconds ago).\nTR: Token {exp} zaman damgasında geçerliliğini yitirmiş ({now - exp} saniye önce).",
                    "details": {"exp": exp, "now": now},
                    "remediation": "Deny authentication requests using this token. Prompt user to login again."
                })
            # Check 3: Too long expiration time
            elif iat and (exp - iat > 3600 * 24 * 7):
                self.findings["low"].append({
                    "title": "Long-lived Token (Expiration > 7 days)",
                    "desc": f"The token has a very long lifespan: {(exp - iat) / 3600:.1f} hours.\nTR: Token'ın ömrü çok uzun: {(exp - iat) / 3600:.1f} saat.",
                    "details": {"lifespan_seconds": exp - iat},
                    "remediation": "Reduce access token lifespan. Use refresh tokens for session extension."
                })

    def _audit_claims(self):
        # Scan payload for sensitive keys
        sensitive_keys = ["password", "pass", "pwd", "hash", "salt", "credit", "card", "ssn", "secret_key"]
        leaked_info = []
        
        for key, val in self.payload.items():
            for sk in sensitive_keys:
                if sk in key.lower():
                    leaked_info.append(f"{key}: '{val}'")
                    
        if leaked_info:
            self.findings["high"].append({
                "title": "Sensitive Information Leak in Payload",
                "desc": f"The token payload leaks confidential data: {', '.join(leaked_info)}. Anyone can read base64 payloads without the signing key.\nTR: Token payload'ı gizli verileri ifşa ediyor: {', '.join(leaked_info)}. Herkes imza anahtarı olmadan base64 verilerini okuyabilir.",
                "details": {"leaked_keys": leaked_info},
                "remediation": "Do not store passwords, hashes, keys, or private user details inside JWT. Store them on the server and use simple session/user identifiers instead."
            })

    def _calculate_risk(self):
        # Risk score calculation formula
        score = 0
        
        # Alg none
        for f in self.findings["critical"]:
            if "none" in f["title"].lower():
                score += 45
            if "weak secret" in f["title"].lower():
                score += 50
                
        for f in self.findings["high"]:
            if "missing expiration" in f["title"].lower():
                score += 15
            if "sensitive information" in f["title"].lower():
                score += 25
                
        for f in self.findings["medium"]:
            if "expired" in f["title"].lower():
                score += 10
                
        for f in self.findings["low"]:
            if "long-lived" in f["title"].lower():
                score += 10
                
        self.risk_score = min(100, score)

    def get_summary(self):
        alg = self.header.get("alg", "None")
        return {
            "algorithm": alg,
            "parsed": self.parsed_successfully,
            "risk_score": self.risk_score,
            "brute_forced_secret": self.brute_forced_secret,
            "findings_counts": {
                "critical": len(self.findings["critical"]),
                "high": len(self.findings["high"]),
                "medium": len(self.findings["medium"]),
                "low": len(self.findings["low"])
            },
            "header": self.header,
            "payload": self.payload
        }

    def generate_json_report(self, output_path):
        report_data = {
            "summary": self.get_summary(),
            "findings": self.findings
        }
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(report_data, f, indent=4, ensure_ascii=False)

    def generate_markdown_report(self, output_path):
        summary = self.get_summary()
        
        md_content = f"""# Web Güvenlik Denetim Raporu — Ömer Yiğit Sürücü

## Hedef / Target
- URL: `JWT Token Analysis`
- Tarih / Date: `{time.strftime('%Y-%m-%d %H:%M:%S')}`
- Test Araçları / Tools: Python JWT Security Auditor

## OWASP Top 10 Uyumluluk / Compliance

| # | Kategori | Durum | Açıklama |
|---|----------|-------|----------|
| A01 | Broken Access Control | {"❌ Sorunlu" if summary["risk_score"] >= 40 else "✅ Güvenli"} | Yetki veya imza kontrolleri |
| A02 | Cryptographic Failures | {"❌ Sorunlu" if summary["brute_forced_secret"] else "✅ Güvenli"} | Zayıf imza anahtarları / Şifreleme |
| A04 | Insecure Design | {"❌ Sorunlu" if "none" in summary["algorithm"].lower() else "✅ Güvenli"} | İmzasız token kabulü |
| A09 | Logging Failures | ⚠️ Riskli | Başarısız oturum izleme eksiklikleri |

## Bulgular / Findings
"""

        # Critical findings
        for f in self.findings["critical"]:
            md_content += f"""
### [Kritik] {f["title"]}
- Risk: {f["desc"]}
- Öneri / Remediation: {f["remediation"]}
"""

        # High findings
        for f in self.findings["high"]:
            md_content += f"""
### [Yüksek] {f["title"]}
- Risk: {f["desc"]}
- Öneri / Remediation: {f["remediation"]}
"""

        # Medium findings
        for f in self.findings["medium"]:
            md_content += f"""
### [Orta] {f["title"]}
- Risk: {f["desc"]}
- Öneri / Remediation: {f["remediation"]}
"""

        # Low findings
        for f in self.findings["low"]:
            md_content += f"""
### [Düşük] {f["title"]}
- Risk: {f["desc"]}
- Öneri / Remediation: {f["remediation"]}
"""

        md_content += f"""
## Güvenlik Puanı / Security Score: {100 - summary["risk_score"]}/100
*(100 tam puan üzerinden zafiyet ağırlıkları düşülerek hesaplanmıştır)*
"""
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(md_content)

    def generate_html_report(self, output_path):
        summary = self.get_summary()
        
        if summary["risk_score"] >= 75:
            score_color = "#ef4444"
            score_bg = "rgba(239, 68, 68, 0.1)"
        elif summary["risk_score"] >= 40:
            score_color = "#f59e0b"
            score_bg = "rgba(245, 158, 11, 0.1)"
        else:
            score_color = "#10b981"
            score_bg = "rgba(16, 185, 129, 0.1)"

        html_content = f"""<!DOCTYPE html>
<html lang="tr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>JWT Security Audit Dashboard</title>
    <link href="https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;600;700&display=swap" rel="stylesheet">
    <style>
        :root {{
            --bg-color: #0b0f19;
            --card-bg: #151c2c;
            --text-main: #f3f4f6;
            --text-muted: #9ca3af;
            --accent: #6366f1;
            --risk-color: {score_color};
            --risk-bg: {score_bg};
            --border: #243049;
            
            --critical: #ef4444;
            --high: #f97316;
            --medium: #eab308;
            --low: #3b82f6;
        }}

        * {{
            box-sizing: border-box;
            margin: 0;
            padding: 0;
        }}

        body {{
            font-family: 'Outfit', sans-serif;
            background-color: var(--bg-color);
            color: var(--text-main);
            line-height: 1.6;
            padding: 2rem;
        }}

        .container {{
            max-width: 1200px;
            margin: 0 auto;
        }}

        header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            border-bottom: 1px solid var(--border);
            padding-bottom: 1.5rem;
            margin-bottom: 2rem;
        }}

        header h1 {{
            font-size: 2.2rem;
            font-weight: 700;
            background: linear-gradient(to right, #6366f1, #a855f7);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }}

        .student-info {{
            font-size: 0.9rem;
            color: var(--text-muted);
            text-align: right;
        }}

        .dashboard-grid {{
            display: grid;
            grid-template-columns: 1fr 2fr;
            gap: 2rem;
            margin-bottom: 2rem;
        }}

        .card {{
            background-color: var(--card-bg);
            border: 1px solid var(--border);
            border-radius: 1rem;
            padding: 1.5rem;
        }}

        .risk-gauge-card {{
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            text-align: center;
        }}

        .risk-gauge {{
            position: relative;
            width: 180px;
            height: 180px;
            display: flex;
            align-items: center;
            justify-content: center;
            border-radius: 50%;
            background: var(--risk-bg);
            border: 8px solid var(--border);
            margin: 1rem 0;
        }}

        .risk-value {{
            font-size: 3rem;
            font-weight: 700;
            color: var(--risk-color);
        }}

        .risk-label {{
            font-weight: 600;
            text-transform: uppercase;
            font-size: 1.1rem;
            color: var(--risk-color);
        }}

        .jwt-layout {{
            display: flex;
            flex-direction: column;
            gap: 1rem;
        }}

        .json-block {{
            background-color: rgba(0, 0, 0, 0.2);
            border: 1px solid var(--border);
            border-radius: 0.5rem;
            padding: 1rem;
            font-family: monospace;
            white-space: pre-wrap;
            color: #38bdf8;
            font-size: 0.9rem;
        }}

        .json-header {{
            font-weight: bold;
            color: var(--text-muted);
            margin-bottom: 0.25rem;
            font-size: 0.85rem;
        }}

        .section-title {{
            font-size: 1.5rem;
            font-weight: 600;
            margin-bottom: 1.2rem;
            margin-top: 2rem;
        }}

        .badge {{
            padding: 0.2rem 0.6rem;
            border-radius: 9999px;
            font-size: 0.75rem;
            font-weight: 700;
        }}

        .badge-critical {{ background-color: rgba(239, 68, 68, 0.1); color: var(--critical); border: 1px solid var(--critical); }}
        .badge-high {{ background-color: rgba(249, 115, 22, 0.1); color: var(--high); border: 1px solid var(--high); }}
        .badge-medium {{ background-color: rgba(234, 179, 8, 0.1); color: var(--medium); border: 1px solid var(--medium); }}
        .badge-low {{ background-color: rgba(59, 130, 246, 0.1); color: var(--low); border: 1px solid var(--low); }}

        .finding-card {{
            background: var(--card-bg);
            border: 1px solid var(--border);
            border-left: 6px solid var(--border);
            border-radius: 0.5rem;
            padding: 1.2rem;
            margin-bottom: 1rem;
        }}

        .finding-card.critical {{ border-left-color: var(--critical); }}
        .finding-card.high {{ border-left-color: var(--high); }}
        .finding-card.medium {{ border-left-color: var(--medium); }}
        .finding-card.low {{ border-left-color: var(--low); }}

        .finding-header {{
            display: flex;
            justify-content: space-between;
            align-items: flex-start;
            margin-bottom: 0.5rem;
        }}

        .finding-title {{
            font-size: 1.1rem;
            font-weight: 600;
        }}

        .finding-desc {{
            color: var(--text-muted);
            font-size: 0.95rem;
            margin-bottom: 0.75rem;
        }}

        .finding-remediation {{
            background-color: rgba(99, 102, 241, 0.05);
            border: 1px dashed rgba(99, 102, 241, 0.3);
            border-radius: 0.4rem;
            padding: 0.8rem;
            font-size: 0.9rem;
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <div>
                <h1>JWT Security Report</h1>
                <p style="color: var(--text-muted)">BGT208 Secure Web Development Final Project</p>
            </div>
            <div class="student-info">
                <p><strong>Öğrenci:</strong> Ömer Yiğit Sürücü</p>
                <p><strong>No:</strong> 2420191034</p>
                <p><strong>Danışman:</strong> Keyvan Arasteh</p>
            </div>
        </header>

        <div class="dashboard-grid">
            <div class="card risk-gauge-card">
                <h3>Vulnerability Risk Score</h3>
                <div class="risk-gauge">
                    <span class="risk-value">{summary["risk_score"]}</span>
                </div>
                <div class="risk-label">
                    { "CRITICAL" if summary["risk_score"] >= 75 else "MEDIUM RISK" if summary["risk_score"] >= 40 else "LOW RISK" }
                </div>
            </div>

            <div class="card jwt-layout">
                <h3>Token Decoded Layout</h3>
                <div>
                    <div class="json-header">HEADER (ALGORITHM & TOKEN TYPE)</div>
                    <div class="json-block">{json.dumps(summary["header"], indent=2)}</div>
                </div>
                <div>
                    <div class="json-header">PAYLOAD (DATA CLAIMS)</div>
                    <div class="json-block">{json.dumps(summary["payload"], indent=2)}</div>
                </div>
            </div>
        </div>

        <div class="section-title">
            <h2>Security Findings ({sum(summary["findings_counts"].values())})</h2>
        </div>
        """

        # Render findings
        for f in self.findings["critical"]:
            html_content += f"""
            <div class="finding-card critical">
                <div class="finding-header">
                    <span class="finding-title">{f["title"]}</span>
                    <span class="badge badge-critical">KRİTİK</span>
                </div>
                <div class="finding-desc">{f["desc"]}</div>
                <div class="finding-remediation">
                    <strong>Öneri:</strong> {f["remediation"]}
                </div>
            </div>
            """

        for f in self.findings["high"]:
            html_content += f"""
            <div class="finding-card high">
                <div class="finding-header">
                    <span class="finding-title">{f["title"]}</span>
                    <span class="badge badge-high">YÜKSEK</span>
                </div>
                <div class="finding-desc">{f["desc"]}</div>
                <div class="finding-remediation">
                    <strong>Öneri:</strong> {f["remediation"]}
                </div>
            </div>
            """

        for f in self.findings["medium"]:
            html_content += f"""
            <div class="finding-card medium">
                <div class="finding-header">
                    <span class="finding-title">{f["title"]}</span>
                    <span class="badge badge-medium">ORTA</span>
                </div>
                <div class="finding-desc">{f["desc"]}</div>
                <div class="finding-remediation">
                    <strong>Öneri:</strong> {f["remediation"]}
                </div>
            </div>
            """

        for f in self.findings["low"]:
            html_content += f"""
            <div class="finding-card low">
                <div class="finding-header">
                    <span class="finding-title">{f["title"]}</span>
                    <span class="badge badge-low">DÜŞÜK</span>
                </div>
                <div class="finding-desc">{f["desc"]}</div>
                <div class="finding-remediation">
                    <strong>Öneri:</strong> {f["remediation"]}
                </div>
            </div>
            """

        html_content += """
    </div>
</body>
</html>
        """
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html_content)

def main():
    parser = argparse.ArgumentParser(description="JWT Security Auditor")
    parser.add_argument("--token", help="Path to a text file containing the raw JWT token")
    parser.add_argument("--raw", help="Raw JWT token string directly")
    parser.add_argument("--output", required=True, help="Base output reports filename prefix")
    args = parser.parse_args()
    
    token = ""
    if args.token:
        if not os.path.exists(args.token):
            print(f"[-] Token file not found: {args.token}", file=sys.stderr)
            sys.exit(1)
        with open(args.token, "r", encoding="utf-8") as f:
            token = f.read().strip()
    elif args.raw:
        token = args.raw.strip()
    else:
        print("[-] Either --token or --raw argument must be provided.", file=sys.stderr)
        sys.exit(1)
        
    out_dir = os.path.dirname(args.output)
    if out_dir and not os.path.exists(out_dir):
        os.makedirs(out_dir, exist_ok=True)
        
    auditor = JWTAuditor(token)
    print(f"[*] Auditing token...")
    if auditor.parse():
        summary = auditor.get_summary()
        print(f"[+] Audit complete!")
        print(f"    Alg: {summary['algorithm']}")
        print(f"    Risk Score: {summary['risk_score']}/100")
        if summary["brute_forced_secret"]:
            print(f"    [!] Cryptographic secret CRACKED: '{summary['brute_forced_secret']}'")
            
        auditor.generate_json_report(args.output + ".json")
        auditor.generate_markdown_report(args.output + ".md")
        auditor.generate_html_report(args.output + ".html")
        print(f"[+] Reports written to {args.output}.[json|md|html]")
    else:
        print("[-] Audit failed.", file=sys.stderr)
        sys.exit(2)

if __name__ == "__main__":
    main()
