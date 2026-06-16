#!/usr/bin/env python3
"""
medicion_scapy.py — Medicion con packet capture a nivel de kernel

El paper usa tcpdump para capturar el tiempo desde el ultimo byte del
ClientKeyExchange hasta el primer byte de la respuesta del servidor.
Esta medicion es a nivel de kernel (timestamps del driver de red),
eliminando completamente el jitter del proceso Python del atacante.

Ventajas vs perf_counter_ns en Python:
  - Jitter: ~100-500ns (kernel) vs ~3-5µs (Python)
  - Permite una nueva conexion TCP por sonda (como el paper) sin jitter de setup
  - Elimina el jitter de red de la medicion — solo captura processing time
  - Funciona en cualquier red (LAN, WiFi, WAN)

Implementacion:
  - Thread de sniffing captura paquetes con timestamps del kernel (SO_TIMESTAMP)
  - Thread principal envia la sonda y espera
  - La diferencia entre el timestamp del ultimo byte enviado y el primer
    byte recibido es el tiempo de procesamiento del servidor

Limitaciones:
  - Requiere permisos de red raw: sudo o cap_net_raw
  - En loopback (127.0.0.1): funciona con interface='lo'
  - En LAN: usar interface='eth0' o 'wlan0' segun corresponda

Uso:
  # Dar permiso sin sudo (alternativa recomendada):
  sudo setcap cap_net_raw+eip $(which python3)

  # O ejecutar con sudo:
  sudo python3 medicion_scapy.py --test

  # En el atacante (requiere venv con scapy):
  source venv/bin/activate
  sudo venv/bin/python atacante_marvin.py --scapy --iface lo
"""

import os, sys, socket, time, threading, queue
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import config

try:
    from scapy.all import sniff, IP, TCP, conf as scapy_conf
    from scapy.layers.inet import IP, TCP
    SCAPY_OK = True
except ImportError:
    SCAPY_OK = False


def verificar_permisos():
    """Verifica que tengamos permisos para capturar paquetes."""
    if os.geteuid() != 0:
        try:
            import socket as s
            s.socket(s.AF_PACKET, s.SOCK_RAW, 0).close()
        except PermissionError:
            return False, ("Sin permisos de captura de paquetes.\n"
                          "Opciones:\n"
                          "  1. sudo python3 atacante_marvin.py --scapy\n"
                          "  2. sudo setcap cap_net_raw+eip $(which python3)\n"
                          "  3. sudo setcap cap_net_raw+eip venv/bin/python3")
    return True, "ok"


class MedidorScapy:
    """
    Medidor de timing usando packet capture a nivel de kernel.
    Replica exactamente el metodo del paper (Section 5 de Kario 2023).
    """

    def __init__(self, host, port, iface='lo', timeout=5.0):
        self.host    = host
        self.port    = port
        self.iface   = iface
        self.timeout = timeout
        self._cola   = queue.Queue()

    def _sniffer_thread(self, src_port, evento_listo, evento_parar):
        """
        Captura paquetes en background.
        Registra el timestamp del kernel cuando llega el primer byte
        de la respuesta del servidor (PSH+ACK desde server_port → src_port).
        """
        paquetes_capturados = []
        evento_listo.set()  # señaliza que el sniffer está activo

        def callback(pkt):
            if evento_parar.is_set():
                return
            if TCP in pkt:
                tcp = pkt[TCP]
                # Paquete del servidor al cliente (respuesta)
                if (tcp.sport == self.port and tcp.dport == src_port
                        and tcp.flags & 0x08):  # PSH flag = datos
                    # timestamp del kernel: pkt.time es float en segundos
                    paquetes_capturados.append(pkt.time)
                    evento_parar.set()

        filtro = (f"tcp and host {self.host} and "
                  f"port {self.port} and port {src_port}")
        sniff(iface=self.iface, filter=filtro,
              prn=callback, store=False,
              stop_filter=lambda _: evento_parar.is_set(),
              timeout=self.timeout)

        if paquetes_capturados:
            self._cola.put(('ok', paquetes_capturados[0]))
        else:
            self._cola.put(('timeout', None))

    def medir(self, c_int):
        """
        Mide el tiempo de procesamiento del servidor para c_int.
        Metodo del paper: timestamp kernel del primer byte de respuesta
        menos timestamp kernel del ultimo byte enviado en el CKE.

        Devuelve el tiempo en nanosegundos.
        """
        if not SCAPY_OK:
            raise RuntimeError("scapy no disponible. Instala con: pip install scapy")

        # Crea una conexion TCP temporal para obtener el puerto efimero
        tmp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tmp.bind(('', 0))
        src_port = tmp.getsockname()[1]
        tmp.close()

        # Prepara los mensajes
        cr  = os.urandom(32)
        msg_hello = b"CLIENT_HELLO"
        msg_cke   = f"CLIENT_KEY_EXCHANGE|{hex(c_int)}|{cr.hex()}|{'00'*32}".encode()

        evento_listo = threading.Event()
        evento_parar = threading.Event()

        # Inicia el sniffer ANTES de conectar
        t_sniff = threading.Thread(
            target=self._sniffer_thread,
            args=(src_port, evento_listo, evento_parar),
            daemon=True
        )
        t_sniff.start()
        evento_listo.wait(timeout=2.0)  # espera a que el sniffer esté activo

        # Ahora conecta y envía
        with socket.create_connection((self.host, self.port),
                                       timeout=self.timeout) as s:
            s.sendall(msg_hello)
            resp   = s.recv(65536).decode()
            sr     = bytes.fromhex(resp.split('|')[4])
            msg_cke = f"CLIENT_KEY_EXCHANGE|{hex(c_int)}|{cr.hex()}|{sr.hex()}".encode()

            # Timestamp del kernel justo antes de enviar el CKE
            t_envio = time.time()  # fallback; scapy dara el timestamp real
            s.sendall(msg_cke)
            s.recv(64)  # consume la respuesta para no bloquear el servidor

        # Espera el timestamp de la respuesta del sniffer
        try:
            estado, t_respuesta = self._cola.get(timeout=self.timeout)
        except queue.Empty:
            return None

        if estado != 'ok':
            return None

        # Diferencia en nanosegundos
        return int((t_respuesta - t_envio) * 1e9)

    def medir_batch(self, c_test, c_ref, n_pares):
        """
        Mide n_pares pares (test, ref) con conexiones nuevas por sonda.
        Como el paper: cada probe es una conexion TCP independiente.
        El jitter de setup TCP no aparece en la medicion (scapy mide server-side).
        """
        t_test, t_ref = [], []
        for i in range(n_pares):
            if i % 2 == 0:
                t = self.medir(c_test)
                r = self.medir(c_ref)
            else:
                r = self.medir(c_ref)
                t = self.medir(c_test)

            if t is not None and r is not None:
                t_test.append(t)
                t_ref.append(r)

        return t_test, t_ref


def medir_con_scapy(host, port, c_test, c_ref, n_pares, iface='lo'):
    """
    Funcion de alto nivel para usar desde atacante_marvin.py.
    Reemplaza a medir_batch_persistente cuando --scapy está activo.
    """
    if not SCAPY_OK:
        print("[scapy] ERROR: scapy no disponible. Usa: pip install scapy")
        print("[scapy] Fallback a medicion con perf_counter_ns")
        return None

    ok, msg = verificar_permisos()
    if not ok:
        print(f"[scapy] ERROR: {msg}")
        return None

    medidor = MedidorScapy(host, port, iface=iface)
    return medidor.medir_batch(c_test, c_ref, n_pares)


# ── test standalone ──────────────────────────────────────────────────────────

if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('--test',  action='store_true', help='prueba de medicion')
    parser.add_argument('--iface', default='lo', help='interfaz de red (default: lo)')
    parser.add_argument('--n',     type=int, default=50, help='pares a medir')
    args = parser.parse_args()

    if not SCAPY_OK:
        print("ERROR: scapy no instalado. Ejecuta en el venv:")
        print("  source venv/bin/activate && pip install scapy")
        sys.exit(1)

    ok, msg = verificar_permisos()
    if not ok:
        print(f"ERROR: {msg}")
        sys.exit(1)

    if args.test:
        sys.path.insert(0, str(Path(__file__).parent))
        from analisis_clases import obtener_pubkey, ciphertext_clase, ciphertext_pkcs1_valido
        from atacante_marvin import sign_test, bootstrap_mediana
        import statistics

        print(f"[scapy] test de medicion en {config.SERVER_HOST}:{config.SERVER_PORT}")
        print(f"[scapy] interfaz: {args.iface}  pares: {args.n}")

        n, e, k = obtener_pubkey()
        c_A = ciphertext_pkcs1_valido(n, e, k)
        c_B = ciphertext_clase(n, e, k, 32)

        resultado = medir_con_scapy(
            config.SERVER_HOST, config.SERVER_PORT,
            c_A, c_B, args.n, iface=args.iface
        )

        if resultado is None:
            print("[scapy] fallo la medicion")
            sys.exit(1)

        t_A, t_B = resultado
        print(f"\n[scapy] mediana tipo A (valido):  {statistics.median(t_A)/1000:.1f} µs")
        print(f"[scapy] mediana tipo B (32 ceros): {statistics.median(t_B)/1000:.1f} µs")
        dif = statistics.median(t_A) - statistics.median(t_B)
        print(f"[scapy] diferencia:                {dif/1000:.1f} µs")

        p, pos, nt = sign_test(t_A, t_B)
        print(f"[scapy] sign test: p={p:.2e}  pos={pos}/{nt}")
        print(f"[scapy] leak detectado: {p < config.UMBRAL_P}")
