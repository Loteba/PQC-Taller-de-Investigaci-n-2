from flask import Flask, jsonify, render_template, request, Response
import time, psutil, csv, io, json, concurrent.futures, hmac, base64, sqlite3, os, hashlib, urllib.request, urllib.error

from combiner import try_unpack_ct_struct, ints_to_bits_threshold, bits_to_bytes, _flatten_to_ints, hkdf_sha256
import hashlib
from combiner import ANDCombiner
import crypto_core, lwe_crypto
from combiner import b64e, b64d
import importlib

app = Flask(__name__)
app.config["TEMPLATES_AUTO_RELOAD"] = True  # refresca templates sin reiniciar

# Nota de documentación (UI):
# El comportamiento por defecto en la UI comunica descifrado exitoso cuando el payload está completo
# y el transcript TLS educativo (si se usa) es válido. Los mensajes de "Falla esperada (modelo AND)"
# se reservan para casos negativos controlados: payload incompleto/corrupto o ataques del Attack Lab.
print("Servidor: generando claves (RSA+LWE)...")
claves = crypto_core.generar_claves_servidor()
print("Listo (RSA+LWE).")

# -------------- Salud --------------
@app.route("/healthz")
def healthz():
    return "ok", 200

# -------------- PQC INFO --------------
@app.route("/api/pqc_info")
def api_pqc_info():
    try:
        info = crypto_core.pqc_info()
        return jsonify({"status": "ok", **info})
    except Exception as e:
        return jsonify({"status": "error", "error": str(e)}), 500

@app.route("/api/pqc_set", methods=["POST", "GET"])
def api_pqc_set():
    if request.method == "GET":
        mode = str(request.args.get("mode", "")).strip().lower()
        alg = request.args.get("alg")
    else:
        body = request.get_json(force=True) or {}
        mode = str(body.get("mode") or "").strip().lower()
        alg = body.get("alg")
    if mode not in ("lwe", "pqc"):
        return jsonify({"status": "error", "error": "mode must be 'lwe' or 'pqc'"}), 400
    try:
        info = crypto_core.set_pqc_backend(mode, alg)
        # Rotar claves para el nuevo backend
        global claves
        claves = crypto_core.generar_claves_servidor()
        return jsonify({"status": "ok", "pqc": info})
    except Exception as e:
        return jsonify({"status": "error", "error": str(e)}), 500

# -------------- PQC DIAGNOSTICO --------------
@app.route("/api/pqc_diag")
def api_pqc_diag():
    out = {"status": "ok"}
    try:
        m = importlib.import_module('oqs')
        out["module_repr"] = repr(m)
        out["module_file"] = getattr(m, "__file__", None)
        out["has_KeyEncapsulation"] = bool(getattr(m, 'KeyEncapsulation', None))
        out["has_KEM"] = bool(getattr(m, 'KEM', None))
        out["enabled_kems"] = []
        try:
            get_kems = getattr(m, 'get_enabled_kems', None)
            if callable(get_kems):
                out["enabled_kems"] = list(get_kems())
        except Exception:
            pass
    except Exception as e:
        out["status"] = "error"
        out["error"] = f"import oqs failed: {e}"
    return jsonify(out)

# -------------- SQLite: repositorio de experimentos --------------
DB_PATH = os.path.join(os.path.dirname(__file__), 'experiments.db')

def db_connect():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn

def db_init():
    conn = db_connect()
    try:
        cur = conn.cursor()
        cur.execute("""
        CREATE TABLE IF NOT EXISTS experiments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT DEFAULT (datetime('now')),
            title TEXT,
            notes TEXT,
            rng_seed TEXT
        )
        """)
        cur.execute("""
        CREATE TABLE IF NOT EXISTS runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            experiment_id INTEGER,
            mode TEXT,
            payload_size INTEGER,
            encrypt_ms REAL,
            decrypt_ms REAL,
            total_bytes INTEGER,
            cpu_pct REAL,
            ok INTEGER,
            FOREIGN KEY(experiment_id) REFERENCES experiments(id)
        )
        """)
        cur.execute("""
        CREATE TABLE IF NOT EXISTS summaries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            experiment_id INTEGER,
            metric TEXT,
            p50 REAL,
            p90 REAL,
            p99 REAL,
            mean REAL,
            throughput REAL,
            FOREIGN KEY(experiment_id) REFERENCES experiments(id)
        )
        """)
        # IA interpretations (opcional)
        cur.execute("""
        CREATE TABLE IF NOT EXISTS ai_interpretations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT DEFAULT (datetime('now')),
            experiment_id INTEGER,
            request_hash TEXT,
            request_json TEXT,
            response_json TEXT,
            FOREIGN KEY(experiment_id) REFERENCES experiments(id)
        )
        """)
        conn.commit()
    finally:
        conn.close()

db_init()

# -------------- PAGINAS --------------
@app.route("/")
def landing():
    return render_template("landing.html", title="Portada")

@app.route("/demo/handshake")
def page_handshake():
    return render_template("handshake.html", title="Handshake - RSA+LWE")

@app.route("/demo/encrypt")
def page_encrypt():
    return render_template("encrypt.html", title="Cifrar - Comparar Clasico vs Hibrido")

@app.route("/demo/decrypt")
def page_decrypt():
    return render_template("decrypt.html", title="Descifrar - Classic/Hybrid")

@app.route("/demo/analytics")
def page_analytics():
    return render_template("analytics.html", title="Analisis en vivo - RSA+LWE")

# -------------- Attack Lab (vista) --------------
@app.route("/demo/attacklab")
def page_attacklab():
    return render_template("attacklab.html", title="Attack Lab - RSA+LWE")

# -------------- API: HANDSHAKE --------------
@app.route("/api/handshake", methods=["POST"])
def api_handshake():
    original, ct_rsa, ct_lwe = crypto_core.cliente_cifrado_hibrido(
        claves["public_rsa"], claves["public_lwe"]
    )
    p = psutil.Process()
    p.cpu_percent(interval=None)
    t0 = time.perf_counter()
    recuperado, shared = crypto_core.servidor_descifrado_hibrido(
        claves["private_rsa"], claves["private_lwe"], ct_rsa, ct_lwe
    )
    cpu_pct = p.cpu_percent(interval=0.05)
    t1 = time.perf_counter()
    sizes = crypto_core.tamanos_serializados(claves["public_rsa"], ct_rsa, ct_lwe)
    ok = (original == recuperado)
    return jsonify({
        "modo": "Hibrido RSA+LWE (orientado a TLS 1.3)",
        "status": "success" if ok else "error",
        "descifrado_ms": (t1 - t0) * 1000.0,
        "cpu_pct_aprox": cpu_pct,
        "sizes_bytes": sizes
    })

@app.route("/api/handshake_batch", methods=["POST"])
def api_handshake_batch():
    data = request.get_json(force=True) or {}
    n = int(data.get("n", 20))
    n = max(5, min(200, n))
    sample = []
    sizes_ref = None
    p = psutil.Process()
    for i in range(n):
        original, ct_rsa, ct_lwe = crypto_core.cliente_cifrado_hibrido(
            claves["public_rsa"], claves["public_lwe"]
        )
        p.cpu_percent(interval=None)
        t0 = time.perf_counter()
        recuperado, shared = crypto_core.servidor_descifrado_hibrido(
            claves["private_rsa"], claves["private_lwe"], ct_rsa, ct_lwe
        )
        cpu = p.cpu_percent(interval=0.02)
        t1 = time.perf_counter()
        s = crypto_core.tamanos_serializados(claves["public_rsa"], ct_rsa, ct_lwe)
        sizes_ref = s
        sample.append({
            "iter": i+1,
            "ok": int(original == recuperado),
            "descifrado_ms": (t1 - t0) * 1000.0,
            "cpu_pct_aprox": cpu
        })
    avg_cpu = sum(x["cpu_pct_aprox"] for x in sample) / len(sample)
    return jsonify({"sample": sample, "avg_cpu_pct": avg_cpu, "sizes_bytes": sizes_ref})

@app.route("/api/handshake_batch_csv")
def api_handshake_batch_csv():
    n = int(request.args.get("n", 20))
    n = max(5, min(200, n))
    rows = []
    p = psutil.Process()
    sizes_ref = None
    for i in range(n):
        original, ct_rsa, ct_lwe = crypto_core.cliente_cifrado_hibrido(
            claves["public_rsa"], claves["public_lwe"]
        )
        p.cpu_percent(interval=None)
        t0 = time.perf_counter()
        recuperado, shared = crypto_core.servidor_descifrado_hibrido(
            claves["private_rsa"], claves["private_lwe"], ct_rsa, ct_lwe
        )
        cpu = p.cpu_percent(interval=0.02)
        t1 = time.perf_counter()
        s = crypto_core.tamanos_serializados(claves["public_rsa"], ct_rsa, ct_lwe)
        sizes_ref = s
        rows.append({
            "iter": i+1,
            "ok": int(original == recuperado),
            "descifrado_ms": (t1 - t0) * 1000.0,
            "cpu_pct_aprox": cpu,
            "pubkey_rsa_bytes": s["pubkey_rsa_bytes"],
            "ciphertext_rsa_bytes": s["ciphertext_rsa_bytes"],
            "ciphertext_lwe_bytes": s["ciphertext_lwe_bytes"],
        })
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=rows[0].keys())
    w.writeheader(); w.writerows(rows)
    return Response(
        buf.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename=handshake_batch_{n}.csv"}
    )

# -------------- API: CIFRAR/COMPARAR --------------
@app.route("/api/encrypt_compare", methods=["POST"])
def api_encrypt_compare():
    text = (request.get_json(force=True) or {}).get("plaintext", "")
    data = text.encode("utf-8")
    classic = crypto_core.classic_encrypt(claves["public_rsa"], data)
    hybrid  = crypto_core.hybrid_encrypt(claves["public_rsa"], claves["public_lwe"], data)
    return jsonify({"classic": classic, "hybrid": hybrid})

@app.route("/api/encrypt_compare_batch", methods=["POST"])
def api_encrypt_compare_batch():
    body = request.get_json(force=True) or {}
    n = max(5, min(200, int(body.get("n", 20))))
    data = (body.get("plaintext") or "").encode("utf-8")
    classic_ms, hybrid_ms = [], []
    classic_sizes, hybrid_sizes = None, None
    for _ in range(n):
        c = crypto_core.classic_encrypt(claves["public_rsa"], data)
        h = crypto_core.hybrid_encrypt(claves["public_rsa"], claves["public_lwe"], data)
        classic_ms.append(c["encrypt_ms"]); hybrid_ms.append(h["encrypt_ms"])
        classic_sizes = c["sizes"]; hybrid_sizes = h["sizes"]
    return jsonify({
        "n": n,
        "classic_ms": classic_ms, "hybrid_ms": hybrid_ms,
        "classic_sizes": classic_sizes, "hybrid_sizes": hybrid_sizes
    })

@app.route("/api/encrypt_compare_batch_csv", methods=["POST"])
def api_encrypt_compare_batch_csv():
    body = request.get_json(force=True) or {}
    n = max(5, min(200, int(body.get("n", 20))))
    data = (body.get("plaintext") or "").encode("utf-8")
    rows = []
    for i in range(n):
        c = crypto_core.classic_encrypt(claves["public_rsa"], data)
        h = crypto_core.hybrid_encrypt(claves["public_rsa"], claves["public_lwe"], data)
        rows.append({
            "iter": i+1,
            "classic_encrypt_ms": c["encrypt_ms"],
            "hybrid_encrypt_ms": h["encrypt_ms"],
            "classic_total_bytes": c["sizes"]["total_bytes"],
            "hybrid_total_bytes": h["sizes"]["total_bytes"],
        })
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=rows[0].keys())
    w.writeheader(); w.writerows(rows)
    return Response(
        buf.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename=encrypt_compare_{n}.csv"}
    )

# -------------- API: Experiments (guardar / recuperar) --------------
@app.route("/api/experiments/save", methods=["POST"])
def api_experiments_save():
    body = request.get_json(force=True) or {}
    title = str(body.get("title") or "Experimento").strip()
    notes = str(body.get("notes") or "").strip()
    rng_seed = str(body.get("rng_seed") or "").strip()
    runs = body.get("runs") or []
    summary = body.get("summary") or {}
    conn = db_connect()
    try:
        cur = conn.cursor()
        cur.execute("INSERT INTO experiments(title, notes, rng_seed) VALUES (?,?,?)", (title, notes, rng_seed))
        exp_id = cur.lastrowid
        if runs:
            rows = []
            for r in runs:
                rows.append((
                    exp_id,
                    str(r.get("mode") or "hybrid"),
                    int(r.get("payload_size") or 0),
                    float(r.get("encrypt_ms") or 0.0),
                    float(r.get("decrypt_ms") or 0.0),
                    int(r.get("total_bytes") or 0),
                    float(r.get("cpu_pct") or 0.0),
                    int(1 if r.get("ok") else 0),
                ))
            cur.executemany("""
            INSERT INTO runs(experiment_id, mode, payload_size, encrypt_ms, decrypt_ms, total_bytes, cpu_pct, ok)
            VALUES (?,?,?,?,?,?,?,?)
            """, rows)
        if summary:
            cur.execute("""
            INSERT INTO summaries(experiment_id, metric, p50, p90, p99, mean, throughput)
            VALUES (?,?,?,?,?,?,?)
            """, (
                exp_id,
                str(summary.get("metric") or "handshake"),
                float(summary.get("p50") or 0.0),
                float(summary.get("p90") or 0.0),
                float(summary.get("p99") or 0.0),
                float(summary.get("mean") or 0.0),
                float(summary.get("throughput") or 0.0),
            ))
        conn.commit()
        return jsonify({"status": "ok", "experiment_id": int(exp_id)})
    except Exception as e:
        conn.rollback()
        return jsonify({"status": "error", "error": str(e)}), 500
    finally:
        conn.close()

@app.route("/api/experiments/<int:exp_id>")
def api_experiments_get(exp_id: int):
    conn = db_connect()
    try:
        cur = conn.cursor()
        cur.execute("SELECT * FROM experiments WHERE id=?", (exp_id,))
        exp = cur.fetchone()
        if not exp:
            return jsonify({"error": "not found"}), 404
        cur.execute("SELECT * FROM runs WHERE experiment_id=? ORDER BY id", (exp_id,))
        runs = [dict(r) for r in cur.fetchall()]
        cur.execute("SELECT * FROM summaries WHERE experiment_id=?", (exp_id,))
        sums = [dict(s) for s in cur.fetchall()]
        return jsonify({"experiment": dict(exp), "runs": runs, "summaries": sums})
    finally:
        conn.close()

@app.route("/experiments/<int:exp_id>/report")
def page_experiment_report(exp_id: int):
    conn = db_connect()
    try:
        cur = conn.cursor()
        cur.execute("SELECT * FROM experiments WHERE id=?", (exp_id,))
        exp = cur.fetchone()
        if not exp:
            return "Not found", 404
        cur.execute("SELECT * FROM runs WHERE experiment_id=? ORDER BY id", (exp_id,))
        runs = [dict(r) for r in cur.fetchall()]
        cur.execute("SELECT * FROM summaries WHERE experiment_id=?", (exp_id,))
        sums = [dict(s) for s in cur.fetchall()]
        # IA (ultima interpretacion asociada)
        cur.execute("SELECT * FROM ai_interpretations WHERE experiment_id=? ORDER BY id DESC LIMIT 1", (exp_id,))
        ai_row = cur.fetchone()
        ai_json = None
        if ai_row:
            try:
                ai_json = json.loads(ai_row["response_json"] or "{}")
            except Exception:
                ai_json = None
        return render_template("experiment_report.html", exp=dict(exp), runs=runs, sums=sums, ai=ai_json, title=f"Reporte Experimento {exp_id}")
    finally:
        conn.close()

# -------------- API: IA Interpret (OpenAI JSON mode) --------------
@app.route("/api/ai/interpret", methods=["POST"])
def api_ai_interpret():
    body = request.get_json(force=True) or {}
    experiment_id = body.get("experiment_id")
    # Limitar series para no enviar datos enormes
    max_pts = 200
    series = body.get("series") or {}
    for k in list(series.keys()):
        v = series.get(k)
        if isinstance(v, list) and len(v) > max_pts:
            series[k] = v[:max_pts]
    body["series"] = series

    # Hash de la solicitud para reproducibilidad
    req_json = json.dumps(body, separators=(",", ":"), sort_keys=True)
    req_hash = hashlib.sha256(req_json.encode("utf-8")).hexdigest()

    # Proveedor: Google AI Studio (preferido) o OpenAI (fallback)
    provider = None
    google_key = os.environ.get("GOOGLE_API_KEY")
    if not google_key:
        try:
            import config_local  # archivo opcional solo en desarrollo
            google_key = getattr(config_local, "GOOGLE_API_KEY", None)
        except Exception:
            google_key = None
    if google_key:
        provider = "google"
    else:
        api_key = os.environ.get("OPENAI_API_KEY")
        if not api_key:
            try:
                import config_local  # archivo opcional solo en desarrollo
                api_key = getattr(config_local, "OPENAI_API_KEY", None)
            except Exception:
                api_key = None
        if not api_key:
            return jsonify({"error": "Missing GOOGLE_API_KEY or OPENAI_API_KEY on server"}), 400
        provider = "openai"

    # Construir mensajes
    system_prompt = (
        "Eres un analista de rendimiento para un prototipo criptografico hibrido RSA+LWE orientado a TLS 1.3. "
        "Explicas hallazgos de forma breve, clara y honesta para un publico no experto. Jamas inventes datos ausentes; si faltan, dilo. "
        "Responde exclusivamente en JSON valido con claves: summary (2-3 lineas), stability (estable/variable/inestable), bottleneck (cpu/memoria/crypto/io/desconocido), outliers_pct (0-100), recommendations (lista corta)."
    )
    user_prompt = (
        "Datos del lote y metricas reducidas en JSON a continuar. Devuelve SOLO el JSON estructurado. "
    )

    try:
        backoff = 1.0
        last_err = None
        for attempt in range(3):
            try:
                if provider == "google":
                    # Google AI Studio (Gemini) - JSON response
                    # Forzamos el modelo solicitado: gemini-2.5-flash
                    model = "gemini-2.5-flash"
                    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={google_key}"
                    g_payload = {
                        "systemInstruction": {"role": "system", "parts": [{"text": system_prompt}]},
                        "contents": [
                            {"role": "user", "parts": [
                                {"text": user_prompt},
                                {"text": req_json}
                            ]}
                        ],
                        "generationConfig": {"responseMimeType": "application/json"}
                    }
                    req = urllib.request.Request(
                        url=url,
                        data=json.dumps(g_payload).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST"
                    )
                    with urllib.request.urlopen(req, timeout=45) as resp:
                        resp_data = json.loads(resp.read().decode("utf-8", "ignore"))
                    content = (
                        resp_data.get("candidates", [{}])[0]
                                 .get("content", {})
                                 .get("parts", [{}])[0]
                                 .get("text", "{}")
                    )
                else:
                    # OpenAI fallback (JSON mode)
                    payload = {
                        "model": body.get("model") or "gpt-4.1-mini",
                        "response_format": {"type": "json_object"},
                        "messages": [
                            {"role": "system", "content": system_prompt},
                            {"role": "user", "content": user_prompt},
                            {"role": "user", "content": req_json},
                        ]
                    }
                    req = urllib.request.Request(
                        url="https://api.openai.com/v1/chat/completions",
                        data=json.dumps(payload).encode("utf-8"),
                        headers={
                            "Authorization": f"Bearer {api_key}",
                            "Content-Type": "application/json"
                        },
                        method="POST"
                    )
                    with urllib.request.urlopen(req, timeout=45) as resp:
                        resp_data = json.loads(resp.read().decode("utf-8", "ignore"))
                    content = resp_data.get("choices", [{}])[0].get("message", {}).get("content", "{}")

                try:
                    out_json = json.loads(content)
                except Exception:
                    out_json = {"error": "model_output_not_json", "raw": content[:2000]}
                break
            except urllib.error.HTTPError as e:
                body_txt = e.read().decode("utf-8", "ignore") if hasattr(e, 'read') else ''
                last_err = {"error": str(e), "body": body_txt, "provider": provider}
                # Retry on 429/500/503
                if e.code in (429, 500, 503) and attempt < 2:
                    time.sleep(backoff)
                    backoff *= 2
                    continue
                return jsonify(last_err), 500
            except Exception as e:
                last_err = {"error": str(e), "provider": provider}
                if attempt < 2:
                    time.sleep(backoff)
                    backoff *= 2
                    continue
                return jsonify({"error": str(e), "hint": "check network/API key", "provider": provider}), 500
        else:
            return jsonify({"error": "unknown_failure", "provider": provider}), 500
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    
    # Guardar en SQLite (opcional)
    try:
        conn = db_connect()
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO ai_interpretations(experiment_id, request_hash, request_json, response_json) VALUES (?,?,?,?)",
            (
                int(experiment_id) if experiment_id else None,
                req_hash,
                req_json,
                json.dumps(out_json, separators=(",", ":"))
            )
        )
        conn.commit()
        conn.close()
    except Exception:
        pass

    return jsonify(out_json)

# -------------- API: rotate server keys (para Replay) --------------
@app.route("/api/rotate_keys", methods=["POST"])
def api_rotate_keys():
    global claves
    claves = crypto_core.generar_claves_servidor()
    return jsonify({"status": "ok", "msg": "server keys rotated"})

# -------------- API: TLS 1.3 educativo (transcript + Finished) --------------
@app.route("/api/handshake_tls_edu", methods=["POST"])
def api_handshake_tls_edu():
    # 1) Cliente genera material (wrap RSA + CT LWE) y K
    K, ct_rsa, ct_lwe = crypto_core.cliente_cifrado_hibrido(
        claves["public_rsa"], claves["public_lwe"]
    )
    # 2) Mensajes estilo TLS mínimos
    ch = {"msg_type": "client_hello", "encap_rsa": b64e(ct_rsa), "ct_lwe": b64e(ct_lwe)}
    sh = {"msg_type": "server_hello", "ack": "ok"}
    # 3) Transcript hash (orden fijo)
    def _canon(o):
        return json.dumps(o, separators=(",", ":"), sort_keys=True).encode("utf-8")
    transcript = _canon(ch) + _canon(sh)
    thash = hashlib.sha256(transcript).hexdigest()
    # 4) Finished = HMAC-SHA256(HKDF(K, info="tls13-finished"), transcript_hash)
    fkey = hkdf_sha256(K, 32, b"tls13-finished")
    fmac = hmac.new(fkey, hashlib.sha256(transcript).digest(), hashlib.sha256).hexdigest()
    return jsonify({
        "clienthello": ch,
        "serverhello": sh,
        "transcript_hash_hex": thash,
        "finished_hex": fmac
    })

@app.route("/api/handshake_tls_verify", methods=["POST"])
def api_handshake_tls_verify():
    body = request.get_json(force=True) or {}
    ch = body.get("clienthello") or {}
    sh = body.get("serverhello") or {}
    recv_fmac = str(body.get("finished_hex") or "").strip().lower()
    # 1) Recalcular K a partir de los artefactos del ClientHello
    try:
        ct_rsa = b64d(ch.get("encap_rsa",""))
        ct_lwe = b64d(ch.get("ct_lwe",""))
        K, _meta = crypto_core.servidor_descifrado_hibrido(
            claves["private_rsa"], claves["private_lwe"], ct_rsa, ct_lwe
        )
    except Exception as e:
        return jsonify({"ok": False, "error": f"decapsulate_failed: {e}"}), 200
    # 2) Canonical transcript + HMAC
    def _canon(o):
        return json.dumps(o, separators=(",", ":"), sort_keys=True).encode("utf-8")
    transcript = _canon(ch) + _canon(sh)
    thash = hashlib.sha256(transcript).hexdigest()
    fkey = hkdf_sha256(K, 32, b"tls13-finished")
    expect = hmac.new(fkey, hashlib.sha256(transcript).digest(), hashlib.sha256).hexdigest()
    ok = (recv_fmac == expect)
    return jsonify({"ok": ok, "transcript_hash_hex": thash, "expected_finished_hex": expect, "received_finished_hex": recv_fmac})

# ------------------- STREAM: ANALYTICS (SSE) -------------------
@app.route("/stream/analytics")
def stream_analytics():
    try:
        rate = float(request.args.get("rate", 10))
    except Exception:
        rate = 10.0
    rate = max(1.0, min(50.0, rate))
    interval = 1.0 / rate

    def gen():
        p = psutil.Process()
        while True:
            try:
                original, ct_rsa, ct_lwe = crypto_core.cliente_cifrado_hibrido(
                    claves["public_rsa"], claves["public_lwe"]
                )
                p.cpu_percent(interval=None)
                t0 = time.perf_counter()
                recuperado, _ = crypto_core.servidor_descifrado_hibrido(
                    claves["private_rsa"], claves["private_lwe"], ct_rsa, ct_lwe
                )
                cpu = p.cpu_percent(interval=0.02)
                t1 = time.perf_counter()
                s = crypto_core.tamanos_serializados(claves["public_rsa"], ct_rsa, ct_lwe)
                obj = {
                    "ts": time.time(),
                    "descifrado_ms": (t1 - t0) * 1000.0,
                    "cpu_pct_aprox": cpu,
                    "ciphertext_rsa_bytes": int(s.get("ciphertext_rsa_bytes", 0)),
                    "ciphertext_lwe_bytes": int(s.get("ciphertext_lwe_bytes", 0)),
                }
                yield f"data: {json.dumps(obj)}\n\n"
                time.sleep(interval)
            except GeneratorExit:
                break
            except Exception as e:
                err = {"error": str(e)}
                yield f"data: {json.dumps(err)}\n\n"
                time.sleep(interval)

    return Response(gen(), mimetype="text/event-stream")

# ------------------- API: MODO ESTRES -------------------
@app.route("/api/stress_handshake", methods=["POST"])
def api_stress_handshake():
    body = request.get_json(force=True) or {}
    try:
        conc = int(body.get("concurrency", 100))
        iters = int(body.get("iterations", 1000))
    except Exception:
        conc, iters = 100, 1000
    conc = max(1, min(1000, conc))
    iters = max(1, min(2000, iters))

    times = []
    errors = 0

    def one():
        nonlocal errors
        try:
            original, ct_rsa, ct_lwe = crypto_core.cliente_cifrado_hibrido(
                claves["public_rsa"], claves["public_lwe"]
            )
            t0 = time.perf_counter()
            _rec, _ = crypto_core.servidor_descifrado_hibrido(
                claves["private_rsa"], claves["private_lwe"], ct_rsa, ct_lwe
            )
            t1 = time.perf_counter()
            return (t1 - t0) * 1000.0
        except Exception:
            errors += 1
            return None

    t_start = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=conc) as ex:
        futures = [ex.submit(one) for _ in range(iters)]
        for fut in concurrent.futures.as_completed(futures):
            v = fut.result()
            if v is not None:
                times.append(v)
    t_end = time.perf_counter()

    times.sort()
    def perc(p):
        if not times:
            return 0.0
        idx = min(len(times)-1, max(0, int(p*(len(times)-1))))
        return times[idx]

    wall = t_end - t_start
    throughput = (len(times) / wall) if wall > 0 else 0.0
    res = {
        "n_ok": len(times),
        "n_err": int(errors),
        "p50_ms": perc(0.50),
        "p90_ms": perc(0.90),
        "p99_ms": perc(0.99),
        "throughput_ops_per_sec": throughput,
        "wall_seconds": wall,
        "concurrency": conc,
        "iterations": iters,
    }
    return jsonify(res)

# -------------- API: DESCIFRAR --------------
@app.route("/api/decrypt_compare", methods=["POST"])
def api_decrypt_compare():
    body = request.get_json(force=True) or {}
    mode = body.get("mode")
    payload = body.get("payload") or {}
    if mode == "classic":
        res = crypto_core.classic_decrypt(claves["private_rsa"], payload)
        return jsonify({
            "mode": "classic",
            "decrypt_ms": res["decrypt_ms"],
            "plaintext": res["plaintext"].decode("utf-8","ignore")
        })
    elif mode == "hybrid":
        res = crypto_core.hybrid_decrypt(claves["private_rsa"], claves["private_lwe"], payload)
        return jsonify({
            "mode": "hybrid",
            "ok": res["ok"],
            "decrypt_ms": res["decrypt_ms"],
            "plaintext": res["plaintext"].decode("utf-8","ignore")
        })
    else:
        return jsonify({"error": "mode must be 'classic' or 'hybrid'"}), 400
    
# -------------- API: SELF-TEST LWE (diagnostico, sin depender de crypto_core) --------------
@app.route("/api/lwe_selftest", methods=["GET"])
def api_lwe_selftest():
    try:
        import hashlib
        def _h(b: bytes) -> str:
            return hashlib.sha256(b).hexdigest()

        # Usamos el combiner ya inicializado dentro de crypto_core para no romper nada
        comb = getattr(crypto_core, "_comb", None)
        if comb is None:
            # Fallback: crear uno nuevo con el mismo modulo LWE
            from combiner import ANDCombiner
            comb = ANDCombiner(lwe_crypto)

        # 1) Emular KEM sobre LWE (o usar KEM nativo si tu modulo lo tiene)
        ct_bytes, k_cli = comb.lwe.encapsulate(claves["public_lwe"])
        # 2) Decapsular con la clave privada LWE del servidor
        k_srv = comb.lwe.decapsulate(claves["private_lwe"], ct_bytes)

        info = {
            "ct_lwe_len_bytes": len(ct_bytes),
            "k_cli_len": len(k_cli),
            "k_srv_len": len(k_srv),
            "k_cli_sha256": _h(k_cli),
            "k_srv_sha256": _h(k_srv),
            "keys_equal": bool(k_cli == k_srv),
        }
        return jsonify({"status": "ok", "info": info})
    except Exception as e:
        return jsonify({"status": "error", "error": str(e)}), 500
    
# -------------- API: LWE PROBE (sondeo de salida decrypt para PKE emulado) --------------
@app.route("/api/lwe_probe", methods=["GET"])
def api_lwe_probe():
    try:
        # Usa el combiner ya inicializado por crypto_core; si no existe, crea uno temporal
        comb = getattr(crypto_core, "_comb", None)
        if comb is None:
            from combiner import ANDCombiner
            import lwe_crypto
            comb = ANDCombiner(lwe_crypto)

        # 1) Encapsular (si hay KEM nativo lo usara; si no, usa PKE emulado del combiner)
        ct_bytes, k_cli = comb.lwe.encapsulate(claves["public_lwe"])

        # 2) Desempaquetar el ciphertext (si es struct serializado)
        ok, ct_struct = try_unpack_ct_struct(ct_bytes)
        ct_for_dec = ct_struct if ok else ct_bytes

        # 3) Llamar DIRECTO al decrypt() del modulo para ver la salida cruda
        raw = comb.lwe.pke_dec_fn(claves["private_lwe"], ct_for_dec)  # puede ser lista/tupla/bytes
        vals = list(_flatten_to_ints(raw))  # lo aplanamos a enteros 0..255 cuando sea posible

        # 4) Estadisticas crudas
        vlen = len(vals)
        vmin = min(vals) if vlen else None
        vmax = max(vals) if vlen else None
        sample_first = vals[:32] if vlen else []

        # 5) Reconstruccion de bits por umbral automatico
        bits = ints_to_bits_threshold(vals) if vlen else []
        P = getattr(comb.lwe, "PKE_BITS", 256)
        if len(bits) < P:
            bits += [0] * (P - len(bits))
        bits = bits[:P]
        ones = sum(bits)

        # 6) Reconstruir s_bytes y derivar K lado servidor
        s_bytes = bits_to_bytes(bits)
        k_srv = hkdf_sha256(s_bytes, 32, b"LWE-PKE-KEM")

        # 7) Hashes para comparar sin exponer secretos
        h_cli = hashlib.sha256(k_cli).hexdigest()
        h_srv = hashlib.sha256(k_srv).hexdigest()

        return jsonify({
            "status": "ok",
            "probe": {
                "ct_lwe_len_bytes": len(ct_bytes),
                "vals_len": vlen,
                "vals_min": vmin,
                "vals_max": vmax,
                "vals_first_32": sample_first,
                "bits_len": len(bits),
                "bits_ones": ones,
                "k_cli_sha256": h_cli,
                "k_srv_sha256": h_srv,
                "keys_equal": bool(k_cli == k_srv)
            }
        })
    except Exception as e:
        return jsonify({"status": "error", "error": str(e)}), 500


if __name__ == "__main__":
    # loopback local: evita firewall
    app.run(host="127.0.0.1", port=5050, debug=True, threaded=True)
