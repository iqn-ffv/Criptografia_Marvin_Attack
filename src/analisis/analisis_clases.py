#!/usr/bin/env python3
"""
analisis_clases.py — Replica la Figura 1 del paper de Kario (2023)

El paper define clases de ciphertext por el numero de bytes cero al inicio
del plaintext descifrado. La clase con MAS ceros es la mas rapida (referencia).
Cada clase tarda diferente porque el bignum resultante tiene distinto tamaño.

Clases replicadas (como el paper para M2Crypto, Fig.1):
  1 cero  → equivale a un plaintext PKCS#1 valido (0x00 0x02 ...)
  0 ceros → plaintext denso, sin ceros al inicio (mas lento)
  2, 4, 8, 16, 32 ceros → progresivamente mas rapido

Referencia: clase con MAS ceros (32), que es la mas rapida.
Grafica: IC bootstrapped de la mediana de diferencias (clase - referencia)

Uso:
  python analisis_clases.py           # usa servidor en .env
  python analisis_clases.py --n 300   # 300 pares por clase
"""

import socket, time, os, sys, argparse
import numpy as np
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from scipy.stats import binom

sys.path.insert(0, str(Path(__file__).parent))
import config

RESULTADOS = Path(__file__).parent / 'resultados'


# ── construccion de ciphertexts por clase ────────────────────────────────────

def bytes_to_int(b): return int.from_bytes(b, 'big')
def int_to_bytes(n, l): return n.to_bytes(l, 'big')


def ciphertext_clase(n, e, k, n_ceros):
    """
    Genera un ciphertext cuyo plaintext descifrado tiene exactamente n_ceros
    bytes 0x00 al inicio, seguidos de bytes no-cero.

    n_ceros=0 → plaintext denso (byte 0 no es cero)
    n_ceros=1 → similar a PKCS#1 valido (0x00 seguido de 0x02...)
    n_ceros=8, 16, 32 → ceros progresivos (tiempos mas bajos en el servidor)

    En el paper: la diferencia de timing es proporcional al numero de
    'palabras' (64 bits) de ceros al inicio del bignum resultante.
    """
    if n_ceros == 0:
        primer_byte = bytes([np.random.randint(1, 256)])
        resto       = os.urandom(k - 1)
        bloque      = primer_byte + resto
    else:
        bloque = b'\x00' * n_ceros + bytes([np.random.randint(1, 256)]) + os.urandom(k - n_ceros - 1)

    m_int = bytes_to_int(bloque) % n
    return pow(m_int, e, n)


def ciphertext_pkcs1_valido(n, e, k):
    """
    Clase especial: PKCS#1 v1.5 valido. El servidor ejecuta PRF completo.
    Tiene 1 byte cero al inicio (0x00 0x02 PS 0x00 M).
    """
    ps_len = k - 48 - 3
    ps = b''
    while len(ps) < ps_len:
        ps += bytes(b for b in os.urandom(ps_len * 2) if b != 0)
    ps = ps[:ps_len]
    bloque = b'\x00\x02' + ps + b'\x00' + b'\x03\x03' + os.urandom(46)
    return pow(bytes_to_int(bloque), e, n)


# ── medicion con conexion persistente ────────────────────────────────────────

def obtener_pubkey():
    with socket.create_connection((config.SERVER_HOST, config.SERVER_PORT), timeout=10) as s:
        s.sendall(b"CLIENT_HELLO")
        resp   = s.recv(65536).decode()
        partes = resp.split('|')
        return int(partes[1], 16), int(partes[2], 16), int(partes[3])


def medir_batch_clases(n, e, k, c_test, c_ref, n_pares):
    """Mide n_pares pares (test, ref) en conexion persistente."""
    cr = os.urandom(32)
    with socket.create_connection(
        (config.SERVER_HOST, config.SERVER_PORT), timeout=config.TIMEOUT
    ) as s:
        s.sendall(b"CLIENT_HELLO")
        resp   = s.recv(65536).decode()
        sr     = bytes.fromhex(resp.split('|')[4])

        msg_t = f"CLIENT_KEY_EXCHANGE|{hex(c_test)}|{cr.hex()}|{sr.hex()}".encode()
        msg_r = f"CLIENT_KEY_EXCHANGE|{hex(c_ref)}|{cr.hex()}|{sr.hex()}".encode()

        t_test, t_ref = [], []
        for i in range(n_pares):
            if i % 2 == 0:
                t0 = time.perf_counter_ns(); s.sendall(msg_t); s.recv(64)
                t_test.append(time.perf_counter_ns() - t0)
                t0 = time.perf_counter_ns(); s.sendall(msg_r); s.recv(64)
                t_ref.append(time.perf_counter_ns() - t0)
            else:
                t0 = time.perf_counter_ns(); s.sendall(msg_r); s.recv(64)
                t_ref.append(time.perf_counter_ns() - t0)
                t0 = time.perf_counter_ns(); s.sendall(msg_t); s.recv(64)
                t_test.append(time.perf_counter_ns() - t0)
    return t_test, t_ref


def sign_test(t_test, t_ref):
    diffs = [a - b for a, b in zip(t_test, t_ref) if a != b]
    n     = len(diffs)
    if n == 0: return 1.0, 0, 0
    pos = sum(1 for d in diffs if d > 0)
    p   = 2 * min(float(binom.cdf(pos, n, 0.5)),
                  float(1 - binom.cdf(pos - 1, n, 0.5)))
    return p, pos, n


def bootstrap_ci(t_test, t_ref, n_bs=5000):
    diffs    = np.array([a - b for a, b in zip(t_test, t_ref)])
    muestras = np.random.choice(diffs, (n_bs, len(diffs)), replace=True)
    medianas = np.median(muestras, axis=1)
    return (float(np.median(diffs)),
            float(np.percentile(medianas, 2.5)),
            float(np.percentile(medianas, 97.5)))


# ── analisis principal ────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--n', type=int, default=config.N_MUESTRAS,
                        help='pares de medicion por clase')
    args = parser.parse_args()
    n_pares = args.n

    print("=" * 65)
    print("  ANALISIS DE CLASES — Replica Figura 1 del paper de Kario (2023)")
    print("  IC bootstrapped de la mediana de diferencias por clase")
    print("=" * 65)

    print(f"\n[clases] obteniendo clave publica del servidor...")
    n, e, k = obtener_pubkey()
    print(f"[clases] RSA-{k*8}")

    # Clases definidas por numero de bytes cero al inicio del plaintext
    # Igual que el paper: de 0 ceros (lento) a 32 ceros (rapido/referencia)
    definicion_clases = [
        (0,  "0 ceros (denso)"),
        (1,  "1 cero  (PKCS#1)"),    # <-- tiene 1 byte 0x00 al inicio como el PKCS#1 real
        (2,  "2 ceros"),
        (4,  "4 ceros"),
        (8,  "8 ceros"),
        (16, "16 ceros"),
        (32, "32 ceros (ref)"),      # referencia: mas ceros = mas rapido
    ]

    n_ceros_ref = 32
    c_ref       = ciphertext_clase(n, e, k, n_ceros_ref)

    print(f"\n[clases] referencia: clase con {n_ceros_ref} bytes cero al inicio")
    print(f"[clases] midiendo {len(definicion_clases)} clases x {n_pares} pares cada una...")
    print(f"[clases] {'clase':20s}  {'mediana diff':>12}  {'IC 95%':>20}  {'p-value':>10}  {'|':1}  detectado")
    print("-" * 80)

    resultados = []
    for n_c, nombre in definicion_clases:
        c_test = ciphertext_clase(n, e, k, n_c) if n_c != 0 else ciphertext_clase(n, e, k, 0)
        t_test, t_ref = medir_batch_clases(n, e, k, c_test, c_ref, n_pares)

        med, lo, hi = bootstrap_ci(t_test, t_ref)
        p, pos, nt  = sign_test(t_test, t_ref)
        detectado   = '✓' if p < config.UMBRAL_P else '✗'
        ic_str      = f"[{lo/1000:+.1f}, {hi/1000:+.1f}]"

        print(f"[clases] {nombre:20s}  {med/1000:+10.1f}µs  {ic_str:>20}  {p:>10.2e}  {'|':1}  {detectado}")
        resultados.append((n_c, nombre, med, lo, hi, p))

    # Clase especial: PKCS#1 válido con PRF
    print(f"\n[clases] midiendo clase especial: PKCS#1 valido (con PRF del servidor)...")
    c_pkcs1            = ciphertext_pkcs1_valido(n, e, k)
    t_test, t_ref = medir_batch_clases(n, e, k, c_pkcs1, c_ref, n_pares)
    med_p, lo_p, hi_p  = bootstrap_ci(t_test, t_ref)
    p_pkcs1, _, _      = sign_test(t_test, t_ref)
    detectado_p        = '✓' if p_pkcs1 < config.UMBRAL_P else '✗'
    ic_pkcs1           = f"[{lo_p/1000:+.1f}, {hi_p/1000:+.1f}]"
    print(f"[clases] {'PKCS#1 valido (PRF)':20s}  {med_p/1000:+10.1f}µs  {ic_pkcs1:>20}  "
          f"{p_pkcs1:>10.2e}  {'|':1}  {detectado_p}")
    resultados.append((-1, "PKCS#1 valido", med_p, lo_p, hi_p, p_pkcs1))

    _graficar(resultados, n_pares)


def _graficar(resultados, n_pares):
    RESULTADOS.mkdir(exist_ok=True)

    etiquetas = [r[1] for r in resultados]
    medianas  = [r[2] / 1000 for r in resultados]
    lo_list   = [r[3] / 1000 for r in resultados]
    hi_list   = [r[4] / 1000 for r in resultados]
    p_vals    = [r[5] for r in resultados]

    fig, ax = plt.subplots(figsize=(12, 6))

    xs        = range(len(resultados))
    err_lo    = [m - l for m, l in zip(medianas, lo_list)]
    err_hi    = [h - m for m, h in zip(medianas, hi_list)]
    colores   = ['tomato' if p < config.UMBRAL_P else 'steelblue' for p in p_vals]

    for i, (x, med, el, eh, color) in enumerate(zip(xs, medianas, err_lo, err_hi, colores)):
        ax.errorbar(x, med, yerr=[[el], [eh]], fmt='o', color=color,
                    capsize=5, capthick=2, markersize=7, linewidth=2)

    ax.axhline(0, color='black', linewidth=0.8, linestyle='--', alpha=0.5)
    ax.set_xticks(list(xs))
    ax.set_xticklabels(etiquetas, rotation=25, ha='right', fontsize=9)
    ax.set_ylabel('Mediana de diferencias vs referencia (µs)\n(positivo = clase mas lenta que referencia)')
    ax.set_title(f'IC 95% bootstrapped — Replica Fig. 1 del paper de Kario (2023)\n'
                 f'n={n_pares} pares/clase  •  rojo=p<{config.UMBRAL_P:.0e}  •  '
                 f'referencia: 32 ceros al inicio')
    ax.set_xlabel('Clase de ciphertext (numero de bytes 0x00 al inicio del plaintext)')

    from matplotlib.lines import Line2D
    ax.legend(handles=[
        Line2D([0], [0], marker='o', color='tomato',   label='leak detectado (p<1e-5)', linestyle=''),
        Line2D([0], [0], marker='o', color='steelblue', label='no detectado',             linestyle=''),
    ], loc='upper right')

    plt.tight_layout()
    ruta = RESULTADOS / 'figura1_clases.png'
    plt.savefig(ruta, dpi=150, bbox_inches='tight')
    plt.close()
    print(f"\n[clases] grafica guardada en {ruta}")
    print(f"[clases] (equivalente a la Figura 1 del paper de Kario, 2023)")


if __name__ == '__main__':
    main()
