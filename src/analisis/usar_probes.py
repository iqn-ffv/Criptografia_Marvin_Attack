#!/usr/bin/env python3
"""
usar_probes.py — Mide y analiza probes pre-generados por generar_probes.py

Workflow de doble-ciego (Seccion 5 del paper de Kario):
  1. generar_probes.py genera y mezcla ciphertexts en orden aleatorio
  2. usar_probes.py los lee del disco y los mide SIN SABER su clase de antemano
  3. Despues de medir todo, agrupa por clase y aplica los tests estadisticos

Este workflow replica la metodologia del paper: la medicion es ciega respecto
a la clase del ciphertext que se esta midiendo.

Uso:
  # Terminal 1:
  python servidor_marvin.py

  # Terminal 2 (genera probes):
  python generar_probes.py --n 50 --seed 42

  # Terminal 2 (mide los probes generados):
  python usar_probes.py
  python usar_probes.py --archivo probes.json --n-ref 50

Salidas en resultados/:
  probes_estadisticas.txt   — resultados por clase
  probes_figura.png         — grafica de IC bootstrapped por clase
"""

import socket, time, os, sys, json, argparse
import numpy as np
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from pathlib import Path
from scipy.stats import binom

sys.path.insert(0, str(Path(__file__).parent))
import config

RESULTADOS = Path(__file__).parent / 'resultados'


def sign_test(t_test, t_ref):
    diffs = [a - b for a, b in zip(t_test, t_ref) if a != b]
    n     = len(diffs)
    if n == 0: return 1.0, 0, 0
    pos = sum(1 for d in diffs if d > 0)
    p   = 2 * min(
        float(binom.cdf(pos, n, 0.5)),
        float(1 - binom.cdf(pos - 1, n, 0.5))
    )
    return p, pos, n


def bootstrap_ci(diffs_ns, n_boot=5000):
    diffs  = np.array(diffs_ns)
    muestras = np.random.choice(diffs, (n_boot, len(diffs)), replace=True)
    medianas = np.median(muestras, axis=1)
    return (float(np.median(diffs)),
            float(np.percentile(medianas, 2.5)),
            float(np.percentile(medianas, 97.5)))


def medir_un_ciphertext(c_int, c_ref_int, s_conn, cr, sr):
    """Mide el tiempo de respuesta del servidor para un ciphertext en conexion persistente."""
    msg_test = f"CLIENT_KEY_EXCHANGE|{hex(c_int)}|{cr.hex()}|{sr.hex()}".encode()
    msg_ref  = f"CLIENT_KEY_EXCHANGE|{hex(c_ref_int)}|{cr.hex()}|{sr.hex()}".encode()
    t0 = time.perf_counter_ns(); s_conn.sendall(msg_test); s_conn.recv(64)
    t_test = time.perf_counter_ns() - t0
    t0 = time.perf_counter_ns(); s_conn.sendall(msg_ref);  s_conn.recv(64)
    t_ref  = time.perf_counter_ns() - t0
    return t_test, t_ref


def obtener_pubkey():
    with socket.create_connection((config.SERVER_HOST, config.SERVER_PORT), timeout=10) as s:
        s.sendall(b"CLIENT_HELLO")
        resp   = s.recv(65536).decode()
        partes = resp.split('|')
        return int(partes[1], 16), int(partes[2], 16), int(partes[3])


def construir_referencia(n, e, k, n_ceros=32):
    """Ciphertext de referencia: muchos ceros al inicio (el mas rapido)."""
    bloque = b'\x00' * n_ceros + bytes([1]) + os.urandom(k - n_ceros - 1)
    m = int.from_bytes(bloque, 'big') % n
    return pow(m, e, n)


def main():
    parser = argparse.ArgumentParser(
        description='Mide probes pre-generados (metodologia doble-ciego del paper)'
    )
    parser.add_argument('--archivo',  default='probes.json',
                        help='archivo de probes en resultados/ (default: probes.json)')
    parser.add_argument('--n-ref',    type=int, default=None,
                        help='pares de referencia por clase (default: n_por_clase del archivo)')
    parser.add_argument('--n-boot',   type=int, default=5000,
                        help='iteraciones bootstrap (default: 5000)')
    args = parser.parse_args()

    ruta_probes = RESULTADOS / args.archivo
    if not ruta_probes.exists():
        print(f"ERROR: {ruta_probes} no existe.")
        print(f"Genera los probes primero con:")
        print(f"  python generar_probes.py --n 50 --seed 42")
        sys.exit(1)

    print("=" * 65)
    print("  MEDICION DE PROBES PRE-GENERADOS (doble-ciego)")
    print("  Replica metodologia Seccion 5, Kario (2023)")
    print("=" * 65)

    with open(ruta_probes) as f:
        data = json.load(f)

    n_pub   = int(data['n'], 16)
    e_pub   = int(data['e'], 16)
    k       = data['k']
    probes  = data['probes']
    clases  = data['clases']
    total   = data['total']
    n_clase = args.n_ref or data['n_por_clase']

    print(f"\n[probes] archivo:   {ruta_probes}")
    print(f"[probes] ciphertexts: {total} mezclados en orden aleatorio")
    print(f"[probes] clases:    {len(clases)} — {', '.join(clases)}")
    print(f"[probes] n/clase:   {data['n_por_clase']}  (usando {n_clase} para referencia)")
    print(f"[probes] servidor:  {config.SERVER_HOST}:{config.SERVER_PORT}")

    # La clave publica en los probes debe coincidir con el servidor activo
    try:
        n_srv, e_srv, k_srv = obtener_pubkey()
    except Exception as ex:
        print(f"\nERROR: no se puede conectar al servidor: {ex}")
        print(f"Asegurate de que servidor_marvin.py este corriendo.")
        sys.exit(1)

    if n_pub != n_srv:
        print(f"\nADVERTENCIA: la clave publica en los probes no coincide con el servidor.")
        print(f"El servidor fue reiniciado y genero una clave nueva.")
        print(f"Regenera los probes con: python generar_probes.py --n {data['n_por_clase']}")
        sys.exit(1)

    # Ciphertext de referencia: igual al que usa generar_probes.py
    c_ref = construir_referencia(n_pub, e_pub, k)

    print(f"\n[probes] iniciando medicion CIEGA (el orden es aleatorio)...")
    print(f"[probes] cada ciphertext se mide contra la misma referencia")

    tiempos_por_clase = {c: {'test': [], 'ref': []} for c in clases}

    cr = os.urandom(32)
    medidos = 0

    # Conexion persistente para toda la sesion de medicion
    with socket.create_connection(
        (config.SERVER_HOST, config.SERVER_PORT), timeout=config.TIMEOUT
    ) as s:
        s.sendall(b"CLIENT_HELLO")
        resp = s.recv(65536).decode()
        sr   = bytes.fromhex(resp.split('|')[4])

        for probe in probes:
            clase_probe = probe['clase']
            c_int       = int(probe['c'], 16)

            t_test, t_ref_t = medir_un_ciphertext(c_int, c_ref, s, cr, sr)
            tiempos_por_clase[clase_probe]['test'].append(t_test)
            tiempos_por_clase[clase_probe]['ref'].append(t_ref_t)
            medidos += 1

            if medidos % 100 == 0:
                print(f"  [{medidos}/{total}] medidos...", flush=True)

    print(f"\n[probes] medicion completa: {medidos} sondas")
    print(f"\n{'clase':20s}  {'n':>4}  {'mediana diff':>12}  {'IC 95%':>22}  {'p-value':>10}  detectado")
    print("-" * 85)

    RESULTADOS.mkdir(exist_ok=True)
    resultados_out = []
    lineas_txt     = []

    lineas_txt.append("ANALISIS DE PROBES PRE-GENERADOS (doble-ciego)\n")
    lineas_txt.append(f"archivo:  {ruta_probes.name}\n")
    lineas_txt.append(f"total:    {medidos} probes medidos\n")
    lineas_txt.append(f"clases:   {', '.join(clases)}\n\n")

    for clase in clases:
        t_test = tiempos_por_clase[clase]['test'][:n_clase]
        t_ref  = tiempos_por_clase[clase]['ref'][:n_clase]

        if not t_test:
            continue

        diffs       = [a - b for a, b in zip(t_test, t_ref)]
        med, lo, hi = bootstrap_ci(diffs, n_boot=args.n_boot)
        p, pos, nt  = sign_test(t_test, t_ref)
        detectado   = 'SI' if p < config.UMBRAL_P else 'no'
        ic_str      = f"[{lo/1000:+.1f}, {hi/1000:+.1f}]"

        print(f"{clase:20s}  {nt:>4}  {med/1000:+10.1f}µs  {ic_str:>22}  {p:>10.2e}  {detectado}")
        lineas_txt.append(f"{clase:20s}: mediana={med/1000:+.1f}µs  IC=[{lo/1000:.1f},{hi/1000:.1f}]µs  "
                          f"p={p:.2e}  pos={pos}/{nt}  detectado={detectado}\n")
        resultados_out.append((clase, nt, med, lo, hi, p))

    # Guardar estadisticas
    ruta_stats = RESULTADOS / 'probes_estadisticas.txt'
    with open(ruta_stats, 'w') as f:
        f.writelines(lineas_txt)
    print(f"\n[probes] estadisticas → {ruta_stats}")

    # Grafica tipo Figura 1 del paper
    fig, ax = plt.subplots(figsize=(12, 6))

    xs       = range(len(resultados_out))
    medianas = [r[2] / 1000 for r in resultados_out]
    err_lo   = [(r[2] - r[3]) / 1000 for r in resultados_out]
    err_hi   = [(r[4] - r[2]) / 1000 for r in resultados_out]
    p_vals   = [r[5] for r in resultados_out]
    etiq     = [r[0] for r in resultados_out]
    colores  = ['tomato' if p < config.UMBRAL_P else 'steelblue' for p in p_vals]

    for x, med, el, eh, col in zip(xs, medianas, err_lo, err_hi, colores):
        ax.errorbar(x, med, yerr=[[el], [eh]], fmt='o', color=col,
                    capsize=5, capthick=2, markersize=8, linewidth=2)

    ax.axhline(0, color='black', linewidth=0.8, linestyle='--', alpha=0.5)
    ax.set_xticks(list(xs))
    ax.set_xticklabels(etiq, rotation=20, ha='right', fontsize=9)
    ax.set_ylabel('Mediana de diferencias vs referencia (µs)')
    ax.set_title(f'Análisis de probes pre-generados — metodología doble-ciego (Kario 2023)\n'
                 f'{medidos} probes medidos en orden aleatorio  •  '
                 f'rojo=leak detectado (p<{config.UMBRAL_P:.0e})')
    ax.set_xlabel('Clase de ciphertext (nombre en probes.json)')

    from matplotlib.lines import Line2D
    ax.legend(handles=[
        Line2D([0], [0], marker='o', color='tomato',    label='Leak detectado', linestyle=''),
        Line2D([0], [0], marker='o', color='steelblue', label='No detectado',   linestyle=''),
    ], loc='upper right')

    plt.tight_layout()
    ruta_fig = RESULTADOS / 'probes_figura.png'
    plt.savefig(ruta_fig, dpi=150, bbox_inches='tight')
    plt.close()
    print(f"[probes] figura      → {ruta_fig}")


if __name__ == '__main__':
    main()
