import importlib.metadata
import pwn

try:
    pwn_version = importlib.metadata.version("pwntools")
    print(f"[+] Pwntools version: {pwn_version}")
except Exception:
    print("[+] Pwntools is installed, but version metadata couldn't be read directly.")

print("[+] Pwntools loaded successfully!")