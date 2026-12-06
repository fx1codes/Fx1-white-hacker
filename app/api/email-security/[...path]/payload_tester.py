import requests
import pwn

def test_target_endpoint(url):
    print(f"[*] Testing target endpoint: {url}")
    try:
        response = requests.get(url, timeout=5)
        print(f"[+] Status Code: {response.status_code}")
    except Exception as e:
        print(f"[-] Connection failed: {e}")

if __name__ == "__main__":
    # Local test or authorized target
    test_target_endpoint("http://127.0.0.1:8000")