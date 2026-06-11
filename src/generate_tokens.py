# -*- coding: utf-8 -*-

import json
import base64
import hmac
import hashlib
import os

def base64url_encode(data):
    if isinstance(data, dict):
        data = json.dumps(data).encode('utf-8')
    elif isinstance(data, str):
        data = data.encode('utf-8')
    encoded = base64.urlsafe_b64encode(data).decode('utf-8')
    return encoded.rstrip('=')

def create_jwt(header, payload, secret=None):
    header_b64 = base64url_encode(header)
    payload_b64 = base64url_encode(payload)
    
    if header.get("alg", "").upper() == "NONE":
        return f"{header_b64}.{payload_b64}."
        
    msg = f"{header_b64}.{payload_b64}".encode('utf-8')
    
    alg_hash = {
        "HS256": hashlib.sha256,
        "HS384": hashlib.sha384,
        "HS512": hashlib.sha512
    }
    
    digest_mod = alg_hash.get(header.get("alg", "HS256").upper(), hashlib.sha256)
    sig = hmac.new(secret.encode('utf-8') if secret else b"", msg=msg, digestmod=digest_mod).digest()
    sig_b64 = base64url_encode(sig)
    
    return f"{header_b64}.{payload_b64}.{sig_b64}"

def main():
    os.makedirs("samples", exist_ok=True)
    
    # 1. Algorithm "none"
    token_none = create_jwt(
        {"alg": "none", "typ": "JWT"},
        {"user_id": 1001, "username": "admin", "role": "admin"}
    )
    with open("samples/token_none_alg.txt", "w") as f:
        f.write(token_none)
        
    # 2. Weak Secret ("secret")
    token_weak = create_jwt(
        {"alg": "HS256", "typ": "JWT"},
        {"user_id": 1002, "username": "omer", "role": "admin"},
        "secret"
    )
    with open("samples/token_weak_secret.txt", "w") as f:
        f.write(token_weak)
        
    # 3. Expired
    token_expired = create_jwt(
        {"alg": "HS256", "typ": "JWT"},
        {"user_id": 1003, "username": "expired_user", "exp": 1420070400}, # Year 2015
        "secure_secret_key_long_enough_to_not_be_guessed"
    )
    with open("samples/token_expired.txt", "w") as f:
        f.write(token_expired)
        
    # 4. Info Disclosure
    token_info = create_jwt(
        {"alg": "HS256", "typ": "JWT"},
        {
            "user_id": 1004, 
            "username": "db_admin", 
            "password": "SuperSecurePassword123!", 
            "db_connection": "postgresql://admin:password@localhost:5432/db",
            "exp": 2000000000 # Year 2033
        },
        "secure_secret_key_long_enough_to_not_be_guessed"
    )
    with open("samples/token_info_disclosure.txt", "w") as f:
        f.write(token_info)
        
    # 5. Secure Token
    token_secure = create_jwt(
        {"alg": "HS256", "typ": "JWT"},
        {"user_id": 1005, "role": "user", "exp": 2000000000},
        "secure_secret_key_long_enough_to_not_be_guessed"
    )
    with open("samples/token_secure.txt", "w") as f:
        f.write(token_secure)
        
    print("[+] Tokens successfully generated in 'samples/' directory.")

if __name__ == "__main__":
    main()
