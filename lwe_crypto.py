# LWE educativo (N=256, Q=7681) - DEMO
# Cifra 1 bit -> 1 (u, v). Para bytes/strings, empacamos 8 bits por byte.
import random
from typing import Tuple

N = 256
Q = 7681  # primo
NOISE_T = 3  # ruido pequeño

def keygen(seed: bytes=None):
    if seed:
        random.seed(seed)
    s = [random.randrange(Q) for _ in range(N)]
    A = [random.randrange(Q) for _ in range(N)]
    return {"public": {"A": A}, "private": {"s": s}}

def encrypt(pub, bit: int):
    r = [random.getrandbits(1) for _ in range(N)]
    e = random.randint(-NOISE_T, NOISE_T)
    u = [(ri * pub["A"][i]) % Q for i,ri in enumerate(r)]
    v = (sum(u) % Q + (Q//2 if bit else 0) + e) % Q
    return (u, v)

def decrypt(priv, ct: Tuple[list,int]):
    u, v = ct
    diff = (v - (sum(u) % Q)) % Q
    return 1 if (Q//4) < diff < (3*Q//4) else 0

# --- Bytes helpers ---
def encrypt_bytes(pub, data: bytes):
    bits = []
    for b in data:
        for i in range(8):
            bits.append((b >> i) & 1)
    cts = [encrypt(pub, bit) for bit in bits]
    return cts

def decrypt_bytes(priv, cts):
    bits = [decrypt(priv, ct) for ct in cts]
    out = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for j in range(8):
            if i + j < len(bits) and bits[i+j]:
                byte |= (1 << j)
        out.append(byte)
    return bytes(out)

# --- Empaquetado binario fijo (para medir tamaños con bytes) ---
def pack_ct(ct):
    u, v = ct
    b = bytearray()
    for x in u:
        b += int(x).to_bytes(2, "big", signed=False)
    b += int(v).to_bytes(2, "big", signed=False)
    return bytes(b)

def unpack_ct(b: bytes):
    u = []
    for i in range(0, 2*N, 2):
        u.append(int.from_bytes(b[i:i+2], "big", signed=False))
    v = int.from_bytes(b[2*N:2*N+2], "big", signed=False)
    return (u, v)

def pack_ct_list(cts):
    out = bytearray()
    for ct in cts:
        out += pack_ct(ct)
    return bytes(out)

def unpack_ct_list(b: bytes):
    unit = 2*N + 2
    cts = []
    for i in range(0, len(b), unit):
        cts.append(unpack_ct(b[i:i+unit]))
    return cts
