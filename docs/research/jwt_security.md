# JWT Security Architecture & Vulnerability Analysis
# JWT Güvenlik Mimarisi ve Zafiyet Analizi

> **Course / Ders:** BGT208 Secure Web Development / Güvenli Web Yazılımı Geliştirme  
> **Student / Öğrenci:** Ömer Yiğit Sürücü (2420191034)  

---

## 1. JSON Web Token (JWT) Architecture / JWT Mimarisi

A JSON Web Token (RFC 7519) is a compact, URL-safe means of representing claims to be transferred between two parties. Structurally, it consists of three Base64url-encoded parts separated by dots (`.`):

$$\text{JWT} = \text{Header} \mathbin{.} \text{Payload} \mathbin{.} \text{Signature}$$

### Header (Başlık)
Specifies the token type (`typ`) and the cryptographic algorithm (`alg`) used to sign the token (e.g., `HS256`, `RS256`, `none`).
*Example:* `{"alg": "HS256", "typ": "JWT"}`

### Payload (Taşıma Verisi)
Contains the claims (statements about the user and metadata). Claims are divided into Registered (e.g., `iss`, `sub`, `exp`, `iat`), Public, and Private claims.
*Example:* `{"sub": "1234567890", "name": "Omer", "role": "admin"}`

### Signature (İmza)
Used to verify that the sender of the JWT is who it claims to be and to ensure that the message wasn't changed along the way. Calculated by signing the encoded header and payload using the key and specified algorithm.

---

## 2. Critical Vulnerability Analysis / Kritik Zafiyet Analizleri

### Algorithm "none" Vulnerability (Algoritma "none" Zafiyeti)
- **Concept:** The JWS specification includes a `none` algorithm indicating that the token is unsigned. If a backend library accepts the `none` algorithm without verifying, an attacker can modify the payload (e.g., changing `role` to `admin`), change the header algorithm to `none`, strip the signature, and submit the modified token.
- **Impact:** Complete authorization bypass.
- **Defense:** Explicitly forbid `none` algorithm tokens in your application middleware. Enforce signature validation.

### Weak Cryptographic Keys (Zayıf Kriptografik Anahtarlar)
- **Concept:** Symmetric algorithms like HS256 rely on a shared secret key. If developers use weak, dictionary-based secrets (e.g., `"secret"`, `"password"`, `"default"`), an attacker can easily capture a valid JWT and perform offline brute-force cracking to extract the key.
- **Impact:** Once the key is recovered, the attacker can sign arbitrary payloads, achieving full session takeover.
- **Defense:** Use cryptographically secure keys (e.g., `openssl rand -hex 32`) with high entropy.

### Algorithm Confusion Attacks (Algoritma Karışıklığı Saldırıları)
- **Concept:** Occurs when an application is configured to use asymmetric algorithms (like RS256/public-private keys) but the developer does not verify the incoming algorithm header. An attacker obtains the server's public key (which is often publicly accessible), modifies the token header to `HS256` (symmetric), signs the token with the public key as the secret, and submits it. If the server verifies it using its public key using HS256, it evaluates as a valid signature.
- **Impact:** Signature bypass.
- **Defense:** Enforce the expected algorithm in code (e.g. `jwt.decode(token, public_key, algorithms=["RS256"])`).

---

## 3. Data Confidentiality & Payload Leakage / Veri Gizliliği ve Sızıntıları

A common architectural misunderstanding is that JWTs are encrypted. **They are only signed.** 
- **The Threat:** Anyone who intercepts a JWT can decode the Base64url Header and Payload strings. Storing passwords, credit card numbers, database credentials, or private personal data inside the JWT is an information disclosure vulnerability.
- **Defense:** Do not store sensitive values in public claims. If encryption is required, use **JSON Web Encryption (JWE)** instead of JWS.

---

## 4. Secure Implementation Cheat Sheet / Güvenli Uygulama Kontrol Listesi

1. **Strict Signature Enforcement:** Never trust the header `alg` parameter implicitly; define valid algorithms in backend verification configurations.
2. **Short lifespan:** Set expiration (`exp`) to a maximum of 15-30 minutes for access tokens. Use Secure HTTPOnly cookies for storing tokens to protect against XSS token hijacking.
3. **Blacklisting / Revocation:** Maintain a database cache (like Redis) of revoked/blacklisted tokens (e.g., for logout or password changes) to manage session termination.
