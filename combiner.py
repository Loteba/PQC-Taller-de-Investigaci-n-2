# -*- coding: utf-8 -*-
"""
combiner.py — Versión simplificada y robusta para el proyecto
Híbrido RSA + LWE (AND-combiner) con KEM emulado para LWE vía PKE bitario.

Objetivo: estabilidad y cero dependencias extra.
"""

import os, base64, json, time
from typing import Tuple, Dict, Any, Iterable, List

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Nota (UI): por defecto la aplicación comunica descifrado exitoso cuando
# ambas mitades (RSA + LWE) están presentes e íntegras y el AEAD valida.
# Las fallas que se muestran en la UI corresponden a pruebas negativas
# (Attack Lab o payload incompleto/corrupto), no a la operación normal.
# ---------------- utilidades básicas ----------------

def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")

def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii")) if s else b""

def hkdf_sha256(k_material: bytes, out_len: int = 32, info: bytes = b"RSA+LWE-HKDF") -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=out_len, salt=None, info=info).derive(k_material)

def aead_encrypt(key32: bytes, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
    nonce = os.urandom(12)
    ct = AESGCM(key32).encrypt(nonce, plaintext, aad)
    return nonce, ct

def aead_decrypt(key32: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
    return AESGCM(key32).decrypt(nonce, ciphertext, aad)

# ---------------- serialización (para CT LWE) ----------------

def _pack_obj(x) -> Any:
    if isinstance(x, (bytes, bytearray, memoryview)):
        return {"__bytes__": b64e(bytes(x))}
    if isinstance(x, tuple):
        return {"__tuple__": [_pack_obj(e) for e in x]}
    if isinstance(x, list):
        return {"__list__": [_pack_obj(e) for e in x]}
    if isinstance(x, int):
        return {"__int__": int(x)}
    if isinstance(x, str):
        return {"__str__": x}
    if isinstance(x, dict):
        return {k: _pack_obj(v) for k, v in x.items()}
    return {"__repr__": repr(x)}

def _unpack_obj(o) -> Any:
    if isinstance(o, dict):
        if "__bytes__" in o: return b64d(o["__bytes__"])
        if "__tuple__" in o: return tuple(_unpack_obj(e) for e in o["__tuple__"])
        if "__list__"  in o: return [_unpack_obj(e) for e in o["__list__"]]
        if "__int__"   in o: return int(o["__int__"])
        if "__str__"   in o: return str(o["__str__"])
        return {k: _unpack_obj(v) for k, v in o.items()}
    return o

def pack_ct_struct(x) -> bytes:
    return b"LCT1:" + json.dumps(_pack_obj(x), separators=(",", ":")).encode("utf-8")

def try_unpack_ct_struct(b: bytes):
    if not isinstance(b, (bytes, bytearray, memoryview)):
        return False, b
    bb = bytes(b)
    if not bb.startswith(b"LCT1:"):
        return False, bb
    try:
        obj = json.loads(bb[5:].decode("utf-8"))
        return True, _unpack_obj(obj)
    except Exception:
        return False, bb

# ---------------- RSA como KEM ----------------

def rsa_keygen(bits: int = 2048):
    sk = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    pk = sk.public_key()
    return sk, pk

def rsa_kem_encapsulate(pk) -> Tuple[bytes, bytes]:
    k = os.urandom(32)
    wrap = pk.encrypt(
        k,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(),
                     label=None)
    )
    return wrap, k

def rsa_kem_decapsulate(sk, wrap: bytes) -> bytes:
    return sk.decrypt(
        wrap,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(),
                     label=None)
    )

# ---------------- coerción robusta ----------------

def _flatten_scalars(x):
    if x is None:
        return []
    if isinstance(x, (bytes, bytearray, memoryview, int, str)):
        return [x]
    if isinstance(x, (list, tuple)):
        out = []
        for e in x:
            out.extend(_flatten_scalars(e))
        return out
    if isinstance(x, dict):
        out = []
        for v in x.values():
            out.extend(_flatten_scalars(v))
        return out
    return [repr(x)]

def _coerce_int(v) -> int:
    try:
        if isinstance(v, int):
            return v & 0xFFFFFFFF
        if isinstance(v, (bytes, bytearray, memoryview)):
            return int(v[0]) if len(v) else 0
        if isinstance(v, str):
            vs = v.strip()
            if vs.isdigit():
                return int(vs)
            vb = vs.encode("utf-8")
            return int(vb[0]) if len(vb) else 0
        try:
            return int(v)
        except Exception:
            vb = repr(v).encode("utf-8")
            return int(vb[0]) if len(vb) else 0
    except Exception:
        return 0

def to_int_list(x) -> list:
    return [_coerce_int(e) for e in _flatten_scalars(x)]

# Aplana a enteros tipo byte (0..255) cuando sea posible
def _flatten_to_ints(x) -> List[int]:
    out: List[int] = []
    for e in _flatten_scalars(x):
        if isinstance(e, int):
            out.append(e & 0xFF)
        elif isinstance(e, (bytes, bytearray, memoryview)):
            out.extend(list(bytes(e)))
        elif isinstance(e, str):
            out.extend(list(e.encode("utf-8")))
        else:
            try:
                out.append(int(e) & 0xFF)
            except Exception:
                out.extend(list(repr(e).encode("utf-8")))
    return [int(v) & 0xFF for v in out]

# ---------------- codec bits ----------------

def bytes_to_bits(b: bytes, n_bits: int) -> List[int]:
    bits: List[int] = []
    for by in b:
        for i in range(8):
            bits.append((by >> (7 - i)) & 1)
    if len(bits) < n_bits:
        bits.extend([0] * (n_bits - len(bits)))
    return bits[:n_bits]

def bits_to_bytes(bits: List[int]) -> bytes:
    out = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for j in range(8):
            if i + j < len(bits) and bits[i + j]:
                byte |= (1 << (7 - j))
        out.append(byte)
    return bytes(out)

# Heurística simple: umbral por media de extremos (min, max)
def ints_to_bits_threshold(vals: List[int]) -> List[int]:
    if not vals:
        return []
    vmin = min(vals)
    vmax = max(vals)
    if vmin == vmax:
        return [1 if vmax != 0 else 0] * len(vals)
    thr = (vmin + vmax) / 2.0
    return [1 if (v > thr) else 0 for v in vals]

# ---------------- mapeo robusto valor->bit ----------------
# Regla súper simple y estable: bit = 1 si el valor "parece no-cero".

def value_to_bit(v) -> int:
    arr = to_int_list(v)
    if not arr:
        return 0
    x = arr[0]
    # Si tu decrypt devuelve 0 para 0 y "algo no cero" para 1, esto funciona.
    # (si devuelve 0 para ambos, ningún mapeo funcionará; ver nota al final)
    return 1 if x != 0 else 0

# ---------------- normalizador de CT ----------------

def normalize_ct_for_decrypt(ct_any):
    if isinstance(ct_any, dict):
        u = ct_any.get("u"); v = ct_any.get("v")
        if u is not None and v is not None:
            return (u, v)
        if "ct" in ct_any:
            return normalize_ct_for_decrypt(ct_any["ct"])
    if isinstance(ct_any, (list, tuple)):
        if len(ct_any) == 2:
            return (ct_any[0], ct_any[1])
        if len(ct_any) == 1:
            return normalize_ct_for_decrypt(ct_any[0])
        if len(ct_any) > 2:
            return (ct_any[0], ct_any[1])
    return (ct_any, 0)

# ---------------- LWE Adapter (sencillo) ----------------

class LWEAdapter:
    """
    Requisitos mínimos:
      - par de funciones PKE: encrypt(pk, bit)  y  decrypt(sk, ct)
    Si existe KEM nativo (encapsulate/decapsulate), se usa; si no, emulamos KEM
    cifrando PKE_BITS bits del secreto s.
    """
    PKE_BITS = 128  # bajado para reducir tamaño del CT y mejorar desempeño

    def __init__(self, lwe_module):
        self.mod = lwe_module

        # keygen o fallbacks (si tu crypto_core ya entrega las claves, igual sirve)
        self.keygen_fn = (getattr(lwe_module, "keygen", None)
                          or getattr(lwe_module, "generate_keys", None)
                          or getattr(lwe_module, "gen_keys", None)
                          or None)

        # primitivas PKE (obligatorias al menos estas)
        self.pke_enc_fn = (getattr(lwe_module, "encrypt", None)
                           or getattr(lwe_module, "pke_encrypt", None)
                           or getattr(lwe_module, "lwe_encrypt", None))
        self.pke_dec_fn = (getattr(lwe_module, "decrypt", None)
                           or getattr(lwe_module, "pke_decrypt", None)
                           or getattr(lwe_module, "lwe_decrypt", None))

        # KEM nativo si existe (no lo exigimos)
        self.encap_fn = getattr(lwe_module, "encapsulate", None) or getattr(lwe_module, "kem_encapsulate", None)
        self.decap_fn = getattr(lwe_module, "decapsulate", None) or getattr(lwe_module, "kem_decapsulate", None)
        self.has_kem = callable(self.encap_fn) and callable(self.decap_fn)

        self.has_pke = callable(self.pke_enc_fn) and callable(self.pke_dec_fn)
        if not self.has_pke and not self.has_kem:
            raise RuntimeError("lwe_crypto: faltan encrypt()/decrypt() o encapsulate()/decapsulate()")

        # si no hay keygen(), intentamos sacar claves desde atributos
        if not callable(self.keygen_fn):
            self._sk_static = (getattr(lwe_module, "PRIVATE_KEY", None)
                               or getattr(lwe_module, "SK", None)
                               or getattr(lwe_module, "priv", None)
                               or getattr(lwe_module, "private_key", None))
            self._pk_static = (getattr(lwe_module, "PUBLIC_KEY", None)
                               or getattr(lwe_module, "PK", None)
                               or getattr(lwe_module, "pub", None)
                               or getattr(lwe_module, "public_key", None))
            if self._sk_static is None or self._pk_static is None:
                # último fallback: pide a crypto_core que genere y exponga
                # (no hacemos nada aquí; crypto_core ya lo hizo en tu flujo)
                pass

    def keygen(self):
        if callable(self.keygen_fn):
            out = self.keygen_fn()
            if isinstance(out, (tuple, list)) and len(out) == 2:
                return out[0], out[1]
            if isinstance(out, dict):
                sk = out.get("sk") or out.get("private") or out.get("secret")
                pk = out.get("pk") or out.get("public")
                return sk, pk
        if getattr(self, "_sk_static", None) is not None and getattr(self, "_pk_static", None) is not None:
            return self._sk_static, self._pk_static
        # sin keygen: dejamos que quien use el adapter pase las claves ya creadas
        raise RuntimeError("LWEAdapter.keygen(): no hay keygen ni claves estáticas disponibles.")

    def encapsulate(self, pk) -> Tuple[bytes, bytes]:
        # preferimos KEM nativo si existe
        if self.has_kem:
            out = self.encap_fn(pk)
            if isinstance(out, (tuple, list)) and len(out) == 2:
                ct, k = out[0], out[1]
            elif isinstance(out, dict):
                ct = out.get("ct") or out.get("ciphertext")
                k  = out.get("k")  or out.get("key") or out.get("shared") or out.get("ss")
            else:
                raise RuntimeError("encapsulate(): formato no reconocido")
            ct_bytes = ct if isinstance(ct, (bytes, bytearray, memoryview)) else pack_ct_struct(ct)
            k_bytes  = bytes(k) if isinstance(k, (bytes, bytearray)) else os.urandom(32) if k is None else bytes([int(k) & 0xFF]) * 32
            return bytes(ct_bytes), k_bytes

        # --- KEM EMULADO (bit-a-bit) ---
        # s = 16 bytes (128 bits) -> para CT más pequeño y estable
        s = os.urandom(16)
        bits = bytes_to_bits(s, self.PKE_BITS)
        ct_list = [self.pke_enc_fn(pk, int(b)) for b in bits]
        # empaquetamos como batch simple
        ct_bytes = pack_ct_struct({"batch": ct_list, "n": len(ct_list)})
        k = hkdf_sha256(s, 32, b"LWE-PKE-KEM")
        return ct_bytes, k

    def decapsulate(self, sk, ct_bytes: bytes) -> bytes:
        if self.has_kem:
            ok, maybe = try_unpack_ct_struct(ct_bytes)
            ct_in = maybe if ok else ct_bytes
            out = self.decap_fn(sk, ct_in)
            if isinstance(out, dict):
                k = out.get("k") or out.get("key") or out.get("shared") or out.get("ss")
            else:
                k = out
            return bytes(k) if isinstance(k, (bytes, bytearray)) else os.urandom(32) if k is None else bytes([int(k) & 0xFF]) * 32

        ok, obj = try_unpack_ct_struct(ct_bytes)
        if not ok or not isinstance(obj, dict) or "batch" not in obj:
            # compat: decrypt de blob
            v = self.pke_dec_fn(sk, ct_bytes if not ok else obj)
            bit = value_to_bit(v)
            s_bytes = bits_to_bytes([bit] * self.PKE_BITS)
            return hkdf_sha256(s_bytes, 32, b"LWE-PKE-KEM")

        bits_out: List[int] = []
        for ct_i in (obj.get("batch") or []):
            ct_norm = normalize_ct_for_decrypt(ct_i)
            try:
                v = self.pke_dec_fn(sk, ct_norm)
            except Exception:
                v = self.pke_dec_fn(sk, ct_i)
            bits_out.append(1 if value_to_bit(v) else 0)

        if len(bits_out) < self.PKE_BITS:
            bits_out += [0] * (self.PKE_BITS - len(bits_out))
        bits_out = bits_out[:self.PKE_BITS]

        s_bytes = bits_to_bytes(bits_out)
        return hkdf_sha256(s_bytes, 32, b"LWE-PKE-KEM")

# ---------------- AND-combiner (RSA + LWE) ----------------

class ANDCombiner:
    def __init__(self, lwe_module):
        self.lwe = LWEAdapter(lwe_module)

    def generate_server_keys(self, rsa_bits: int = 2048) -> Dict[str, Any]:
        sk_rsa, pk_rsa = rsa_keygen(rsa_bits)
        # Si tu crypto_core ya trae claves LWE, no llames keygen() aquí.
        sk_lwe, pk_lwe = self.lwe.keygen()
        return {"private_rsa": sk_rsa, "public_rsa": pk_rsa, "private_lwe": sk_lwe, "public_lwe": pk_lwe}

    # Handshake
    def handshake_client(self, pub_rsa, pub_lwe) -> Tuple[bytes, bytes, bytes]:
        wrap_rsa, k_rsa = rsa_kem_encapsulate(pub_rsa)
        ct_lwe_b, k_lwe = self.lwe.encapsulate(pub_lwe)
        K = hkdf_sha256(k_rsa + k_lwe, 32, b"HKDF-HANDSHAKE")
        return K, wrap_rsa, ct_lwe_b

    def handshake_server(self, priv_rsa, priv_lwe, wrap_rsa: bytes, ct_lwe_b: bytes) -> Tuple[bytes, Dict[str, Any]]:
        k_rsa = rsa_kem_decapsulate(priv_rsa, wrap_rsa)
        k_lwe = self.lwe.decapsulate(priv_lwe, ct_lwe_b)
        K = hkdf_sha256(k_rsa + k_lwe, 32, b"HKDF-HANDSHAKE")
        return K, {"kdf": "HKDF-SHA256", "len": 32}

    # tamaños
    @staticmethod
    def sizes_report(pub_rsa, wrap_rsa: bytes, ct_lwe_b: bytes) -> Dict[str, int]:
        pem = pub_rsa.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return {
            "pubkey_rsa_bytes": len(pem),
            "ciphertext_rsa_bytes": len(wrap_rsa),
            "ciphertext_lwe_bytes": len(ct_lwe_b),
        }

    # DEM (cifrar/descifrar datos)
    def hybrid_encrypt(self, pub_rsa, pub_lwe, data: bytes) -> Dict[str, Any]:
        t0 = time.perf_counter()
        wrap_rsa, k_rsa = rsa_kem_encapsulate(pub_rsa)
        ct_lwe_b, k_lwe = self.lwe.encapsulate(pub_lwe)
        K = hkdf_sha256(k_rsa + k_lwe, 32, b"HKDF-DATA")
        nonce, ct = aead_encrypt(K, data, aad=b"HYBRID-RSA+LWE-AEAD")
        t1 = time.perf_counter()
        sizes = {
            "rsa_bytes": len(wrap_rsa),
            "lwe_bytes": len(ct_lwe_b),
            "aead_bytes": len(ct),
            "total_bytes": len(wrap_rsa) + len(ct_lwe_b) + len(ct) + len(nonce)
        }
        return {
            "encrypt_ms": (t1 - t0) * 1000.0,
            "sizes": sizes,
            "payload": {
                "encap_rsa": b64e(wrap_rsa),
                "ct_lwe":    b64e(ct_lwe_b),
                "nonce":     b64e(nonce),
                "ciphertext": b64e(ct)
            }
        }

    def hybrid_decrypt(self, priv_rsa, priv_lwe, payload: Dict[str, Any]) -> Dict[str, Any]:
        wrap_rsa = b64d(payload.get("encap_rsa", ""))
        ct_lwe_b = b64d(payload.get("ct_lwe", ""))
        nonce    = b64d(payload.get("nonce", ""))
        ct       = b64d(payload.get("ciphertext", ""))
        t0 = time.perf_counter()
        try:
            k_rsa = rsa_kem_decapsulate(priv_rsa, wrap_rsa)
            k_lwe = self.lwe.decapsulate(priv_lwe, ct_lwe_b)
            K = hkdf_sha256(k_rsa + k_lwe, 32, b"HKDF-DATA")
            pt = aead_decrypt(K, nonce, ct, aad=b"HYBRID-RSA+LWE-AEAD")
            ok = True
        except Exception:
            pt = b""
            ok = False
        t1 = time.perf_counter()
        return {"ok": ok, "decrypt_ms": (t1 - t0) * 1000.0, "plaintext": pt}
