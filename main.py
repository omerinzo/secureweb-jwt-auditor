# -*- coding: utf-8 -*-

import os
import subprocess
import sys

def main():
    print("[*] Starting JWT Security Auditor batch runs...")
    
    samples = [
        ("samples/token_none_alg.txt", "reports/none_alg_report"),
        ("samples/token_weak_secret.txt", "reports/weak_secret_report"),
        ("samples/token_expired.txt", "reports/expired_report"),
        ("samples/token_info_disclosure.txt", "reports/info_disclosure_report"),
        ("samples/token_secure.txt", "reports/secure_report")
    ]
    
    # Ensure reports directory exists
    os.makedirs("reports", exist_ok=True)
    
    success = True
    for token_file, output in samples:
        print(f"\n[*] Auditing token in {token_file}...")
        cmd = [sys.executable, "src/jwt_auditor.py", "--token", token_file, "--output", output]
        
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode == 0:
            print(result.stdout.strip())
        else:
            print(f"[-] Failed to audit {token_file}")
            print(result.stderr, file=sys.stderr)
            success = False
            
    if success:
        print("\n[+] Batch audits complete! Reports generated in the './reports' folder.")
    else:
        print("\n[-] Batch audits completed with errors.")
        sys.exit(1)

if __name__ == "__main__":
    main()
