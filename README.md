# CryptoPoscuantica (RSA + LWE — Transición PQC)

Prototipo educativo de un modelo híbrido RSA + LWE orientado a TLS 1.3. Mide latencia, CPU y tamaños, y permite exportar resultados a CSV e informes HTML.

- Backend: Flask (Python)
- Cripto: RSA (KEM emulado con OAEP) + LWE educativo (PKE por bit, con KEM emulado)
- Frontend: Templates Jinja + Chart.js

IMPORTANTE: LWE aquí es DEMO (no un KEM NIST). No usar en producción.

## Requisitos
- Python 3.10+
- Windows/macOS/Linux

## Instalación
```bash
python -m venv .venv
# PowerShell (Windows)
. .venv/Scripts/Activate.ps1
# o bien en bash (Linux/macOS)
# source .venv/bin/activate
pip install -r requirements.txt
```

## Ejecución
```bash
python server.py
```
Abrir: `http://127.0.0.1:5000`

## Endpoints clave
- `POST /api/handshake` — Ejecuta un handshake híbrido (descifrado en servidor) y devuelve métricas.
- `POST /api/handshake_batch` — Ejecuta N corridas y devuelve muestra + métricas agregadas.
- `GET  /api/handshake_batch_csv?n=50` — Exporta CSV del lote.
- `POST /api/encrypt_compare` — Compara cifrado clásico vs híbrido sobre un texto.

## Cliente de ejemplo (`client.py`)
Llama a `/api/handshake` y a `/api/encrypt_compare` para imprimir tamaños.

## Notas de seguridad
- Este repo es educativo. LWE no es un algoritmo NIST y el combiner es demostrativo.
- No incluir claves API reales en el repositorio. Usar variables de entorno:
  - `GOOGLE_API_KEY` (opcional, para IA en reportes)
  - `OPENAI_API_KEY` (fallback)

## Desarrollo
- Código Python en `crypto_core.py`, `combiner.py`, `lwe_crypto.py`.
- UI en `templates/` y `static/`.

## Benchmarks
`benchmark.py` genera `resultados_matriz.csv`. Ajustar `N` con variable de entorno `N`.

## Licencia
Uso académico/demostrativo. No apto para producción.

---

## Opcional: PQC real (liboqs / ML-KEM)
Puedes activar un KEM real (Kyber/ML-KEM) usando liboqs. Pasos rápidos:

1) Instala python-oqs (Open Quantum Safe) según tu SO.
2) Define variables de entorno para activar el backend real:
   - `USE_PQC_LIB=1`
   - Opcional: `PQC_ALG=ML-KEM-512` (por defecto), `ML-KEM-768`, `ML-KEM-1024`
3) Ejecuta el servidor normalmente. El sistema intentará usar `pqc_kem` (liboqs). Si liboqs no está disponible, caerá en el LWE educativo sin romper la app.

### Estado en la UI
- La barra superior muestra un badge “PQC: …” con el backend actual.
- El botón “Cambiar PQC” alterna entre `LWE demo` y `ML-KEM-*` cuando el backend real está disponible.

---

## Alternativa sin instalar liboqs en Windows: Servicio remoto
En Windows, algunas versiones de `python-oqs` no funcionan bien. Como alternativa puedes correr un microservicio con oqs en Linux/WSL y consumirlo desde la app en Windows.

1) En una máquina Linux/WSL con oqs instalado:
   ```bash
   # En el repo, activar venv e instalar requisitos
   python -m venv .venv && source .venv/bin/activate
   pip install -r requirements.txt
   python pqc_remote_service.py  # expone /keygen, /encap, /decap en :5055 por defecto
   ```
2) En Windows (app principal):
   - Define `USE_PQC_LIB=1`
   - Define `PQC_REMOTE_URL=http://127.0.0.1:5055` (o la IP de la máquina Linux)
   - Opcional `PQC_ALG=ML-KEM-512`

Con esto, `pqc_kem.py` enviará las operaciones KEM vía HTTP al servicio remoto. Si el servicio no está disponible, el sistema vuelve a LWE demo de forma segura.

---

## Despliegue (próximo paso)
- Docker + Gunicorn, exponiendo `0.0.0.0:$PORT`.
- Añadir endpoint `GET /healthz` (pendiente).
- Para persistencia en cloud, considerar Postgres; localmente se usa SQLite (`experiments.db`).
