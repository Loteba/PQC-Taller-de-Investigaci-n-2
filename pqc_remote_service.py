from flask import Flask, request, jsonify
import base64, os

try:
    import oqs  # type: ignore
except Exception as e:
    raise SystemExit("Este servicio requiere python-oqs instalado: " + str(e))

app = Flask(__name__)

def _alg():
    a = request.json.get('alg') if request.is_json else (request.args.get('alg') or None)
    return (a or os.environ.get('PQC_ALG') or 'ML-KEM-512').strip()

def _kem_ctx(alg):
    if hasattr(oqs,'KeyEncapsulation'): return oqs.KeyEncapsulation(alg)
    if hasattr(oqs,'KEM'): return oqs.KEM(alg)
    raise RuntimeError('oqs no expone API KEM')

@app.route('/keygen', methods=['POST'])
def keygen():
    alg = _alg()
    with _kem_ctx(alg) as kem:
        pk = kem.generate_keypair()
        try:
            sk = kem.export_secret_key()
        except Exception:
            sk = kem.export_secret_key_bytes()
    return jsonify({
        'alg': alg,
        'public': base64.b64encode(pk).decode('ascii'),
        'private': base64.b64encode(sk).decode('ascii')
    })

@app.route('/encap', methods=['POST'])
def encap():
    j = request.get_json(force=True)
    alg = (j.get('alg') or _alg())
    pk = base64.b64decode(j['public'])
    with _kem_ctx(alg) as kem:
        ct, k = kem.encap_secret(pk)
    return jsonify({'ct': base64.b64encode(ct).decode('ascii'), 'k': base64.b64encode(k).decode('ascii')})

@app.route('/decap', methods=['POST'])
def decap():
    j = request.get_json(force=True)
    alg = (j.get('alg') or _alg())
    ct = base64.b64decode(j['ct'])
    sk = base64.b64decode(j['secret'])
    with _kem_ctx(alg) as kem:
        try:
            kem.import_secret_key(sk)
        except Exception:
            kem.import_secret_key_bytes(sk)
        k = kem.decap_secret(ct)
    return jsonify({'k': base64.b64encode(k).decode('ascii')})

if __name__ == '__main__':
    port = int(os.environ.get('PORT','5055'))
    app.run(host='127.0.0.1', port=port)

