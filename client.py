import requests, time

SERVER = "http://127.0.0.1:5000"

def handshake():
    t0 = time.perf_counter()
    r = requests.post(f"{SERVER}/api/handshake", json={})
    t1 = time.perf_counter()
    print("HTTP", r.status_code, r.json())
    print(f"RTT total ms: {(t1-t0)*1000.0:.3f}")

def demo_encrypt_compare():
    payload = {"plaintext": "123456"}
    r = requests.post(f"{SERVER}/api/encrypt_compare", json=payload)
    j = r.json()
    print("classic_total_bytes:", j["classic"]["sizes"]["total_bytes"],
          "hybrid_total_bytes:", j["hybrid"]["sizes"]["total_bytes"])

if __name__ == "__main__":
    handshake()
    demo_encrypt_compare()
