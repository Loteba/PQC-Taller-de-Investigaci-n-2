# -*- coding: utf-8 -*-
"""
pqc_kem.py
Wrapper simple sobre liboqs para exponer una interfaz KEM compatible con LWEAdapter:
  - keygen() -> {"public": bytes, "private": bytes, "alg": str}
  - encapsulate(pk_bytes) -> (ct_bytes, k_bytes)
  - decapsulate(sk_bytes, ct_bytes) -> k_bytes

Se elige el algoritmo por la variable de entorno PQC_ALG (por defecto: "ML-KEM-512").
Si liboqs no está instalado, este módulo lanzará ImportError al importar.
"""

import os, base64, json
from typing import Tuple, Dict, Any

REMOTE_URL = os.environ.get("PQC_REMOTE_URL", "").strip()

try:
    import oqs  # type: ignore
except Exception:
    oqs = None  # uso remoto si REMOTE_URL está definido


ALG_DEFAULT = os.environ.get("PQC_ALG", "ML-KEM-512").strip() or "ML-KEM-512"


def _alg() -> str:
    alg = os.environ.get("PQC_ALG")
    return alg.strip() if alg else ALG_DEFAULT


def _kem_ctx(alg: str):
    """Devuelve un gestor de contexto KEM compatible con versiones.
    Algunas versiones exponen oqs.KeyEncapsulation y otras oqs.KEM.
    """
    if oqs and hasattr(oqs, "KeyEncapsulation"):
        return oqs.KeyEncapsulation(alg)
    if oqs and hasattr(oqs, "KEM"):
        return oqs.KEM(alg)
    raise AttributeError("oqs no expone KeyEncapsulation ni KEM")


def _export_sk(kem) -> bytes:
    if hasattr(kem, "export_secret_key"):
        return kem.export_secret_key()
    # Algunas versiones usan diferente nombre; intentamos fallback
    if hasattr(kem, "export_secret_key_bytes"):
        return kem.export_secret_key_bytes()
    raise AttributeError("oqs: no se pudo exportar la clave secreta (API no compatible)")


def _import_sk(kem, sk: bytes) -> None:
    if hasattr(kem, "import_secret_key"):
        kem.import_secret_key(sk)
        return
    if hasattr(kem, "import_secret_key_bytes"):
        kem.import_secret_key_bytes(sk)
        return
    raise AttributeError("oqs: no se pudo importar la clave secreta (API no compatible)")


def keygen(seed: bytes = None) -> Dict[str, Any]:
    alg = _alg()
    if REMOTE_URL:
        import requests
        r = requests.post(f"{REMOTE_URL}/keygen", json={"alg": alg}, timeout=20)
        j = r.json()
        pk = base64.b64decode(j["public"]) ; sk = base64.b64decode(j["private"])
        return {"public": pk, "private": sk, "alg": j.get("alg", alg)}
    # liboqs gestiona RNG internamente; el seed se ignora aquí
    with _kem_ctx(alg) as kem:
        pk = kem.generate_keypair()
        sk = _export_sk(kem)
    return {"public": pk, "private": sk, "alg": alg}


def encapsulate(public_key: bytes) -> Tuple[bytes, bytes]:
    alg = _alg()
    if REMOTE_URL:
        import requests
        r = requests.post(f"{REMOTE_URL}/encap", json={"alg": alg, "public": base64.b64encode(public_key).decode("ascii")}, timeout=20)
        j = r.json()
        ct = base64.b64decode(j["ct"]) ; k = base64.b64decode(j["k"]) ; return (ct, k)
    with _kem_ctx(alg) as kem:
        ct, k = kem.encap_secret(public_key)
    return (ct, k)


def decapsulate(secret_key: bytes, ciphertext: bytes) -> bytes:
    alg = _alg()
    if REMOTE_URL:
        import requests
        r = requests.post(f"{REMOTE_URL}/decap", json={"alg": alg, "secret": base64.b64encode(secret_key).decode("ascii"), "ct": base64.b64encode(ciphertext).decode("ascii")}, timeout=20)
        j = r.json()
        return base64.b64decode(j["k"])
    # Para decapsular hay que importar primero la clave secreta
    with _kem_ctx(alg) as kem:
        _import_sk(kem, secret_key)
        k = kem.decap_secret(ciphertext)
    return k
