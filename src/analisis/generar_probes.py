#!/usr/bin/env python3
"""
generar_probes.py — Pre-generacion de ciphertexts (metodologia double-blind)

El paper (Seccion 5) pre-genera todos los ciphertexts y los guarda en disco
en orden ALEATORIO antes de empezar la medicion. Durante la medicion, el
script solo lee del disco y envia secuencialmente.

Por que esto importa:
  - Si generamos el ciphertext justo antes de medirlo, el tiempo de generacion
    (pow(m, e, n) en Python) podria estar correlacionado con el tipo de ciphertext.
  - Con pre-generacion, el orden de medicion es completamente independiente
    de la generacion: doble-ciego real.
  - Los probes guardados son reproducibles (misma semilla → mismo orden).

Uso:
  python generar_probes.py                    # genera y guarda probes
  python generar_probes.py --n 500            # 500 por clase
  python generar_probes.py --seed 42          # semilla reproducible
  python generar_probes.py --archivo mis_probes.json

El atacante carga los probes con:
  python atacante_marvin.py --probes probes.json
"""

import os, sys, json, random, argparse
from pathlib import Path
from Crypto.Util.number import bytes_to_long

sys.path.insert(0, str(Path(__file__).parent))
import config

RESULTADOS = Path(__file__).parent / 'resultados'

CLASES = [
    ('referencia',    32),   # 32 ceros al inicio → mas rapido, referencia
    ('16_ceros',      16),
    ('8_ceros',        8),
    ('4_ceros',        4),
    ('2_ceros',        2),
    ('pkcs1_1cero',    1),   # similar en estructura a PKCS#1 valido
    ('0_ceros',        0),   # plaintext denso → mas lento
]


def obtener_pubkey():
    import socket
    with socket.create_connection((config.SERVER_HOST, config.SERVER_PORT), timeout=10) as s:
        s.sendall(b"CLIENT_HELLO")
        resp   = s.recv(65536).decode()
        partes = resp.split('|')
        return int(partes[1], 16), int(partes[2], 16), int(partes[3])


def generar_ciphertext(n, e, k, n_ceros):
    if n_ceros == 0:
        bloque = bytes([random.randint(1, 255)]) + os.urandom(k - 1)
    else:
        bloque = b'\x00' * n_ceros + bytes([random.randint(1, 255)]) + os.urandom(k - n_ceros - 1)
    m_int = bytes_to_long(bloque) % n
    return pow(m_int, e, n)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--n',       type=int, default=config.N_MUESTRAS,
                        help='ciphertexts por clase (default: N_MUESTRAS del .env)')
    parser.add_argument('--seed',    type=int, default=None,
                        help='semilla aleatoria para reproducibilidad')
    parser.add_argument('--archivo', type=str, default='probes.json',
                        help='nombre del archivo de salida en resultados/')
    args = parser.parse_args()

    if args.seed is not None:
        random.seed(args.seed)
        print(f"[probes] semilla fijada: {args.seed} (resultados reproducibles)")

    print(f"[probes] obteniendo clave publica del servidor...")
    n, e, k = obtener_pubkey()
    print(f"[probes] RSA-{k*8}  n={hex(n)[:24]}...")
    print(f"[probes] generando {args.n} ciphertexts por clase ({len(CLASES)} clases)...")

    # Genera todos los ciphertexts con su etiqueta de clase
    todos = []
    for nombre_clase, n_ceros in CLASES:
        print(f"[probes]   clase '{nombre_clase}' ({n_ceros} ceros)...", end=' ', flush=True)
        for i in range(args.n):
            c_int = generar_ciphertext(n, e, k, n_ceros)
            todos.append({
                'clase':   nombre_clase,
                'n_ceros': n_ceros,
                'c':       hex(c_int),
                'idx':     i,
            })
        print(f"{args.n} generados")

    # Mezcla aleatoria — esto es el doble-ciego del paper
    # El orden de medicion es independiente de la clase
    random.shuffle(todos)
    print(f"\n[probes] total: {len(todos)} ciphertexts mezclados (orden aleatorio)")

    # Guarda en disco
    RESULTADOS.mkdir(exist_ok=True)
    ruta = RESULTADOS / args.archivo
    meta = {
        'n_por_clase': args.n,
        'clases':      [c[0] for c in CLASES],
        'n_ceros_map': {c[0]: c[1] for c in CLASES},
        'seed':        args.seed,
        'total':       len(todos),
        'n':           hex(n),
        'e':           hex(e),
        'k':           k,
        'probes':      todos,
    }
    with open(ruta, 'w') as f:
        json.dump(meta, f)

    print(f"[probes] guardado en {ruta} ({ruta.stat().st_size // 1024} KB)")
    print(f"[probes] uso:")
    print(f"[probes]   python atacante_marvin.py --probes {args.archivo}")
    print(f"[probes]   python analisis_clases.py --probes {args.archivo}")


if __name__ == '__main__':
    main()
