import os
import csv
import time
import psutil

import crypto_core

N = int(os.environ.get("N", "100"))


def run():
    claves = crypto_core.generar_claves_servidor()
    rows = []
    for i in range(N):
        original, ct_rsa, ct_lwe = crypto_core.cliente_cifrado_hibrido(
            claves["public_rsa"], claves["public_lwe"]
        )
        p = psutil.Process()
        p.cpu_percent(interval=None)
        t0 = time.perf_counter()
        recuperado, _shared = crypto_core.servidor_descifrado_hibrido(
            claves["private_rsa"], claves["private_lwe"], ct_rsa, ct_lwe
        )
        cpu = p.cpu_percent(interval=0.02)
        t1 = time.perf_counter()
        sizes = crypto_core.tamanos_serializados(claves["public_rsa"], ct_rsa, ct_lwe)
        ok = (original == recuperado)

        # Timings: tolerar ausencia de 'timings' en claves
        timings = {}
        if isinstance(claves, dict):
            maybe = claves.get("timings")
            if isinstance(maybe, dict):
                timings = maybe

        keygen_rsa_ms = float((timings.get("keygen_rsa_ms") if timings else 0.0) or 0.0)
        keygen_lwe_ms = float((timings.get("keygen_lwe_ms") if timings else 0.0) or 0.0)

        rows.append({
            "iter": i + 1,
            "ok": int(ok),
            "descifrado_ms": (t1 - t0) * 1000.0,
            "cpu_pct_aprox": cpu,
            "pubkey_rsa_bytes": sizes["pubkey_rsa_bytes"],
            "ciphertext_rsa_bytes": sizes["ciphertext_rsa_bytes"],
            "ciphertext_lwe_bytes": sizes["ciphertext_lwe_bytes"],
            "keygen_rsa_ms": keygen_rsa_ms,
            "keygen_lwe_ms": keygen_lwe_ms,
        })

    with open("resultados_matriz.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=rows[0].keys())
        w.writeheader()
        w.writerows(rows)
    print(f"OK: resultados_matriz.csv con {len(rows)} filas")


if __name__ == "__main__":
    run()

