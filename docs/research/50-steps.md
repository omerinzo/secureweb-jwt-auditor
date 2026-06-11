# JWT Security & Attack Scenarios — 50-Step Learning Path
# JWT Güvenliği ve Saldırı Senaryoları — 50 Adımlık Öğrenme Yolu

> **Course / Ders:** Secure Web Development (BGT208) · Istinye University
> **Student / Öğrenci:** Ömer Yiğit Sürücü (2420191034)

---

## Part 1: JWT Architecture & Basic Operations / Kısım 1: JWT Mimarisi ve Temel İşlemler
1. **Step 1: What are the three parts of a JSON Web Token (JWT)?**  
   * **Concept:** Header, Payload, and Signature, separated by dots (`.`).
2. **Step 2: How do I inspect a raw JWT token without any tools?**  
   * **Command:** Split the string by the `.` character.
3. **Step 3: How do I decode the base64url-encoded Header in Python?**  
   * **Command:** `base64.urlsafe_b64decode(header_b64 + '==')`
4. **Step 4: How do I decode the base64url-encoded Payload?**  
   * **Command:** `base64.urlsafe_b64decode(payload_b64 + '==')`
5. **Step 5: What is the difference between standard Base64 and Base64url encoding?**  
   * **Concept:** Base64url replaces `+` with `-`, `/` with `_`, and strips padding `=` for URL safety.
6. **Step 6: Can anyone read the payload of a signed JWT?**  
   * **Concept:** Yes. The payload is public and readable. It is signed for integrity, not encrypted for confidentiality.
7. **Step 7: What does the `alg` header parameter specify?**  
   * **Concept:** The cryptographic signing algorithm, such as `HS256`, `RS256`, or `none`.
8. **Step 8: What does the `typ` header parameter specify?**  
   * **Concept:** The type of token, typically set to `JWT`.
9. **Step 9: What is a claim in a JWT?**  
   * **Concept:** A piece of information asserted about the subject (user ID, username, roles).
10. **Step 10: What are registered claims?**  
    * **Concept:** Standard claims recommended by RFC 7519, including `iss` (issuer), `sub` (subject), `exp` (expiration), `iat` (issued at).

---

## Part 2: Vulnerability Analysis & Exploits / Kısım 2: Zafiyet Analizleri ve İstismar
11. **Step 11: What is the algorithm "none" vulnerability?**  
    * **Concept:** A JWS feature indicating no signature is present. If the backend accepts it, anyone can forge claims.
12. **Step 12: How do I forge a token using the "none" algorithm?**  
    * **Command:** Set header `alg` to `none`, change payload, and submit token with empty signature (ends with `.`).
13. **Step 13: How does case sensitivity affect algorithm "none" checks?**  
    * **Concept:** Some decoders fail if the header uses mixed-case like `nOnE` or `None`.
14. **Step 14: What is the risk of using symmetric keys (HMAC) for JWTs?**  
    * **Concept:** The same secret key is used to sign and verify. If an attacker cracks the secret, they can forge tokens.
15. **Step 15: How can a weak HMAC secret key be brute-forced offline?**  
    * **Tool:** Hashcat / JWT Auditor  
    * **Command:** `python src/jwt_auditor.py --token samples/token_weak_secret.txt --output reports/brute`
16. **Step 16: What is the minimum recommended length for an HS256 secret key?**  
    * **Concept:** At least 256 bits (32 bytes) of random entropy.
17. **Step 17: What is the Algorithm Confusion (Key Confusion) attack?**  
    * **Concept:** Tricking a backend to verify an RS256 token using HS256 with the server's public key as the secret.
18. **Step 18: Why does the public key act as the secret in Algorithm Confusion?**  
    * **Concept:** The server uses the public key (which is public) to verify asymmetric tokens, but verifying using HS256 makes it treat that key as a symmetric shared secret.
19. **Step 19: How do I obtain a target's public key for an algorithm confusion test?**  
    * **Concept:** Often exposed at `/.well-known/jwks.json` or extracted from SSL certificates.
20. **Step 20: What is the risk of missing the `exp` (expiration) claim?**  
    * **Concept:** The token never expires. If stolen, it remains valid indefinitely.
21. **Step 22: What is the risk of excessive expiration lifespans (e.g. 1 year)?**  
    * **Concept:** Increases the window of opportunity for an attacker holding a leaked token.
22. **Step 22: What is sensitive information disclosure in a JWT?**  
    * **Concept:** Storing sensitive values (passwords, connection strings, keys) in the unencrypted payload.
23. **Step 23: How do I inspect a token payload for sensitive keys?**  
    * **Tool:** Python JSON parsing  
    * **Command:** Scan keys for `password`, `pwd`, `hash`, `secret`.
24. **Step 24: What is a Replay Attack in JWT?**  
    * **Concept:** Intercepting a valid token and re-sending it to access resources without authorizing.
25. **Step 25: How does the `jti` (JWT ID) claim prevent replay attacks?**  
    * **Concept:** Assigns a unique identifier to each token, which the server tracks to ensure it is only used once.

---

## Part 3: Intermediate Auditing & Verification / Kısım 3: İleri Seviye Denetim ve Doğrulama
26. **Step 26: How do I check if a signature matches a given HS256 secret?**  
    * **Tool:** Python HMAC  
    * **Command:** `hmac.new(secret.encode(), f"{header}.{payload}".encode(), hashlib.sha256).digest()`
27. **Step 27: How do I safely compare two cryptographic signature digests?**  
    * **Command:** `hmac.compare_digest(sig_a, sig_b)` to prevent timing attacks.
28. **Step 28: What is a timing attack in token signature verification?**  
    * **Concept:** An attacker measures the milliseconds it takes for string comparisons to guess correct signature bytes.
29. **Step 29: How do I audit the `kid` (Key ID) header claim?**  
    * **Concept:** Ensure it refers to a valid key identifier and isn't vulnerable to path traversal (e.g., `kid: "../../../dev/null"`).
30. **Step 30: What is the `kid` Path Traversal vulnerability?**  
    * **Concept:** Forcing the server to read a local file (like `/dev/null` which is empty/predictable) to use as the verification secret.
31. **Step 31: How do I audit the `jku` (JWK Set URL) header claim?**  
    * **Concept:** Verifying that the server only fetches keys from trusted, local domains, not arbitrary attacker URLs.
32. **Step 32: What is `jku` hijacking?**  
    * **Concept:** Pointing the `jku` header to a malicious server containing an attacker's public keys.
33. **Step 33: How does JWK (JSON Web Key) represent a public key?**  
    * **Concept:** Standard JSON structure representing key properties (modulus `n`, exponent `e`, key type `kty`).
34. **Step 34: How do I verify RS256 signatures in Python manually?**  
    * **Tool:** `cryptography` library  
    * **Command:** `public_key.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())`
35. **Step 35: What is the risk of using JWT tokens inside URL query parameters?**  
    * **Concept:** Tokens leak via server access logs, browser history, and HTTP `Referer` headers.

---

## Part 4: Token Management & Storage / Kısım 4: Token Yönetimi ve Depolama
36. **Step 36: Where is the most secure place to store JWT access tokens in a web browser?**  
    * **Concept:** An `HttpOnly`, `Secure`, `SameSite=Strict` cookie to protect against XSS and CSRF.
37. **Step 37: Why is LocalStorage insecure for storing JWT tokens?**  
    * **Concept:** Accessible by any JavaScript code running on the origin, making it vulnerable to XSS token theft.
38. **Step 38: What is CSRF (Cross-Site Request Forgery) in cookie-stored JWTs?**  
    * **Concept:** Browsers automatically attach cookies to requests, allowing malicious sites to submit unauthorized actions.
39. **Step 39: How does `SameSite=Strict/Lax` protect cookie-stored JWTs?**  
    * **Concept:** Restricts cookies from being sent along with cross-site requests.
40. **Step 40: What is a Refresh Token?**  
    * **Concept:** A long-lived token used to request new short-lived access tokens without asking the user to re-authenticate.
41. **Step 41: How should refresh tokens be stored on the server side?**  
    * **Concept:** Stored as hashed values in a database, allowing revocation.
42. **Step 42: What is Refresh Token Rotation?**  
    * **Concept:** Issuing a new refresh token every time an access token is refreshed, invalidating the old one.
43. **Step 43: How does Refresh Token Rotation detect theft?**  
    * **Concept:** If an old refresh token is reused, the server flags it as a breach and immediately invalidates all active sessions for that user.
44. **Step 44: What is stateless JWT validation?**  
    * **Concept:** Verifying signature and claims mathematically without querying a database.
45. **Step 45: What is the trade-off of stateless validation?**  
    * **Concept:** Instant authentication, but revoking a token before its natural expiration is difficult.

---

## Part 5: Mitigations & Defense Controls / Kısım 5: Azaltma ve Savunma Kontrolleri
46. **Step 46: How do I revoke a stateless JWT immediately (Blacklisting)?**  
    * **Concept:** Store revoked token IDs (`jti`) in a high-speed in-memory cache (like Redis) until their expiration time.
47. **Step 47: How do I implement authorization middleware for role-based access?**  
    * **Concept:** Read `role` claim from validated JWT and verify if it matches required API endpoint permissions.
48. **Step 48: How do I handle clock skew during expiration checks?**  
    * **Concept:** Configure a small leeway (e.g., 60 seconds) in token decoding libraries to account for minor server clock differences.
49. **Step 49: What is JSON Web Encryption (JWE)?**  
    * **Concept:** An encrypted JWT format, rendering the payload ciphertext and unreadable without the decryption key.
50. **Step 50: What is the ultimate defense against JWT vulnerabilities?**  
    * **Concept:** Always utilize reputable, actively maintained libraries (like PyJWT), strictly define allowed algorithms, use high-entropy keys, keep lifetimes short, and store tokens in secure cookies.
