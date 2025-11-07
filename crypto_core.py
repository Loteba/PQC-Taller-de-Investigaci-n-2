# -*- coding: utf-8 -*-
"""
crypto_core.py
Interfaz estable para server.py (AND-combiner en todo).

Documentación (UI): por defecto el flujo está orientado a descifrado exitoso cuando
encap_rsa y ct_lwe están presentes e íntegros (AND: RSA+LWE) y el AEAD valida.
Las fallas se inducen sólo en pruebas negativas (Attack Lab o payload incompleto).
"""

import os, time
from typing import Tuple, Dict, Any
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes

import lwe_crypto
from combiner import ANDCombiner, b64e, b64d

# Selección dinámica del módulo PQC: liboqs (si está disponible y habilitado) o LWE educativo
def _select_pqc_module():
    """Elige el backend PQC. Si USE_PQC_LIB=1 pero liboqs no está operativo,
    hace fallback automático a LWE educativo para evitar fallas en arranque.
    """
    use_pqc = str(os.environ.get("USE_PQC_LIB", "0")).strip() in ("1", "true", "True")
    if not use_pqc:
        return lwe_crypto
    try:
        import pqc_kem  # wrapper local sobre liboqs
        # Verificación suave: comprobar que el módulo 'oqs' expone una API KEM
        try:
            import oqs  # type: ignore
            if not (hasattr(oqs, 'KeyEncapsulation') or hasattr(oqs, 'KEM')):
                raise RuntimeError('oqs no expone API KEM (KeyEncapsulation/KEM)')
        except Exception as ee:
            raise RuntimeError(str(ee))
        return pqc_kem
    except Exception as e:
        print("[crypto_core] Aviso: backend PQC no disponible (", e, ") → usando LWE educativo.")
        # Fuerza a modo LWE para que el resto de flujo funcione
        os.environ["USE_PQC_LIB"] = "0"
        return lwe_crypto

_comb = ANDCombiner(_select_pqc_module())

# ---- PQC info ----
def pqc_info() -> Dict[str, str]:
    try:
        mod = _comb.lwe.mod
        name = getattr(mod, "__name__", str(mod))
        if name.endswith("pqc_kem") or name == "pqc_kem":
            # liboqs backend activo
            alg = None
            try:
                alg_fn = getattr(mod, "_alg", None)
                if callable(alg_fn):
                    alg = alg_fn()
            except Exception:
                alg = None
            return {"backend": "pqc_lib", "module": name, "algorithm": alg or (os.environ.get("PQC_ALG") or "ML-KEM-512")}
        else:
            return {"backend": "lwe_demo", "module": name, "algorithm": "LWE-educativo"}
    except Exception:
        return {"backend": "unknown", "module": "-", "algorithm": "-"}


def set_pqc_backend(mode: str = "lwe", alg: str = None) -> Dict[str, str]:
    """
    Cambia el backend PQC en caliente.
    mode: 'lwe' (educativo) | 'pqc' (liboqs/ML-KEM)
    alg:  ML-KEM-512 | ML-KEM-768 | ML-KEM-1024 (opcional)
    Devuelve pqc_info() tras aplicar.
    """
    global _comb
    mode = (mode or "").strip().lower()
    if mode == "pqc":
        if alg:
            os.environ["PQC_ALG"] = str(alg)
        os.environ["USE_PQC_LIB"] = "1"
        try:
            # Reconstruir y autoverificar keygen de liboqs
            _comb = ANDCombiner(_select_pqc_module())
            info = pqc_info()
            # Probar keygen para detectar AttributeError de oqs tempranamente
            _ = _comb.lwe.keygen()
            return info
        except Exception as e:
            # Revertir a LWE si el backend PQC falla (p.ej., oqs sin KeyEncapsulation)
            os.environ["USE_PQC_LIB"] = "0"
            _comb = ANDCombiner(_select_pqc_module())
            raise RuntimeError(f"pqc_backend_unavailable: {e}")
    else:
        # LWE educativo
        os.environ["USE_PQC_LIB"] = "0"
        # No importa si PQC_ALG queda seteado; _select_pqc_module lo ignora.
        _comb = ANDCombiner(_select_pqc_module())
        return pqc_info()

# ---- claves servidor ----
def generar_claves_servidor() -> Dict[str, Any]:
    return _comb.generate_server_keys(rsa_bits=2048)

# ---- handshake ----
def cliente_cifrado_hibrido(pub_rsa, pub_lwe) -> Tuple[bytes, bytes, bytes]:
    return _comb.handshake_client(pub_rsa, pub_lwe)

def servidor_descifrado_hibrido(priv_rsa, priv_lwe, encap_rsa: bytes, ct_lwe: bytes) -> Tuple[bytes, Dict[str, Any]]:
    return _comb.handshake_server(priv_rsa, priv_lwe, encap_rsa, ct_lwe)

def tamaños_serializados(pub_rsa, encap_rsa: bytes, ct_lwe: bytes) -> Dict[str, int]:
    return _comb.sizes_report(pub_rsa, encap_rsa, ct_lwe)

# ---- clásico (solo comparativa) ----
def classic_encrypt(pub_rsa, data: bytes) -> Dict[str, Any]:
    t0 = time.perf_counter()
    ct = pub_rsa.encrypt(
        data,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(),
                     label=None)
    )
    t1 = time.perf_counter()
    return {
        "encrypt_ms": (t1 - t0) * 1000.0,
        "ciphertext": b64e(ct),
        "sizes": {"total_bytes": len(ct)},
        "payload": {"ciphertext": b64e(ct)}
    }

def classic_decrypt(priv_rsa, payload: Dict[str, Any]) -> Dict[str, Any]:
    ct = b64d(payload.get("ciphertext", ""))
    t0 = time.perf_counter()
    try:
        pt = priv_rsa.decrypt(
            ct,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                         algorithm=hashes.SHA256(),
                         label=None)
        )
        ok = True
    except Exception:
        pt = b""
        ok = False
    t1 = time.perf_counter()
    return {"ok": ok, "decrypt_ms": (t1 - t0) * 1000.0, "plaintext": pt}

# ---- híbrido AND-combiner ----
def hybrid_encrypt(pub_rsa, pub_lwe, data: bytes) -> Dict[str, Any]:
    return _comb.hybrid_encrypt(pub_rsa, pub_lwe, data)

def hybrid_decrypt(priv_rsa, priv_lwe, payload: Dict[str, Any]) -> Dict[str, Any]:
    return _comb.hybrid_decrypt(priv_rsa, priv_lwe, payload)

# Alias ASCII para evitar problemas de encoding en otros mdulos
def tamanos_serializados(pub_rsa, encap_rsa: bytes, ct_lwe: bytes) -> Dict[str, int]:
    return _comb.sizes_report(pub_rsa, encap_rsa, ct_lwe)
