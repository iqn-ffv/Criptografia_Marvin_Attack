"""
servidor_marvin.py — Servidor RSA con timing side-channel simulado

Implementa el comportamiento vulnerable descrito en el paper (Seccion 2):
el servidor ejecuta el PRF solo cuando el padding PKCS#1 v1.5 es valido,
creando una diferencia de tiempo medible entre los dos casos.

El servidor siempre responde HANDSHAKE_DONE independientemente de si el
padding fue valido o no — no hay oraculo explicito, solo la diferencia
de tiempo revela el resultado (Seccion 2, "The Oracle").

Uso: python servidor_marvin.py
"""

import socket
import threading
import hashlib
import hmac as hmac_mod
import os
import sys
import time
from pathlib import Path
from Crypto.PublicKey import RSA as CryptoRSA
from Crypto.Cipher import AES

sys.path.insert(0, str(Path(__file__).parent))
import config

SCRIPT_DIR = Path(__file__).parent
RESULTADOS = SCRIPT_DIR / 'resultados'


def int_to_bytes(n, length):
    return n.to_bytes(length, byteorder='big')


def pad_aes(data):
    pad_len = 16 - len(data) % 16
    return data + bytes([pad_len]) * pad_len


def unpad_aes(data):
    return data[:-data[-1]]


def prf(secret, label, seed, size=48):
    """PRF de TLS 1.2 usando HMAC-SHA256 (RFC 5246, seccion 5)."""
    result = b''
    A = label + seed
    while len(result) < size:
        A = hmac_mod.new(secret, A, hashlib.sha256).digest()
        result += hmac_mod.new(secret, A + label + seed, hashlib.sha256).digest()
    return result[:size]


class ServidorMarvin:
    def __init__(self):
        print(f"[servidor] generando RSA-{config.RSA_BITS}...", flush=True)
        self._key = CryptoRSA.generate(config.RSA_BITS)
        self.n    = self._key.n
        self.e    = self._key.e
        self.d    = self._key.d
        self.k    = config.RSA_BITS // 8

        self._session_lock    = threading.Lock()
        self._session_aes_key = None
        self._lock            = threading.Lock()
        self._consultas       = 0

        self._guardar_clave()
        print(f"[servidor] RSA-{config.RSA_BITS} listo")
        print(f"[servidor] n = {hex(self.n)[:32]}...")
        print(f"[servidor] escuchando en {config.SERVER_BIND_HOST}:{config.SERVER_PORT}")

    def _guardar_clave(self):
        RESULTADOS.mkdir(exist_ok=True)
        ruta = RESULTADOS / 'clave_real_servidor.txt'
        with open(ruta, 'w') as f:
            f.write(f"n={hex(self.n)}\n")
            f.write(f"e={hex(self.e)}\n")
            f.write(f"d={hex(self.d)}\n")
            f.write(f"k={self.k}\n")
        print(f"[servidor] clave privada guardada en {ruta}")

    def _procesar_cke(self, c_int, client_random, server_random):
        """
        Descifra el ClientKeyExchange y deriva claves de sesion si el padding es valido.

        Camino valido:  RSA decrypt → PKCS#1 check (pasa) → PRF → sleep(EXTRA_DELAY_S)
        Camino invalido: RSA decrypt → PKCS#1 check (falla) → retorna

        EXTRA_DELAY_S amplifica la diferencia de tiempo para que sea detectable
        con medicion a nivel de aplicacion Python. El paper mide con tcpdump a
        nivel de paquete (~1ns precision); en Python el jitter es ~3ms, por lo
        que se necesita una señal mayor que los 12µs naturales del PRF.
        """
        m_int  = self._key._decrypt(c_int)
        bloque = int_to_bytes(m_int, self.k)

        es_valido = (bloque[0] == 0x00 and bloque[1] == 0x02)
        if es_valido:
            sep = bloque.find(b'\x00', 2)
            if sep >= 10:
                pms           = bloque[sep + 1:]
                master_secret = prf(pms, b"master secret",
                                    client_random + server_random, 48)
                key_block     = prf(master_secret, b"key expansion",
                                    server_random + client_random, 64)
                with self._session_lock:
                    self._session_aes_key = key_block[:16]
                if config.EXTRA_DELAY_S > 0:
                    time.sleep(config.EXTRA_DELAY_S)

        with self._lock:
            self._consultas += 1
            if self._consultas % 1000 == 0:
                print(f"[servidor] handshakes procesados: {self._consultas:,}", flush=True)

    def _manejar(self, conn, addr):
        try:
            with conn:
                while True:
                    data = conn.recv(65536)
                    if not data:
                        break
                    partes = data.decode('utf-8', errors='replace').strip().split('|')
                    cmd    = partes[0]

                    if cmd in ('CLIENT_HELLO', 'GET_PUBKEY'):
                        sr   = os.urandom(32)
                        resp = (f"SERVER_HELLO|{hex(self.n)}"
                                f"|{hex(self.e)}|{self.k}|{sr.hex()}")
                        conn.sendall(resp.encode())

                    elif cmd == 'CLIENT_KEY_EXCHANGE':
                        c_int  = int(partes[1], 16)
                        cr     = bytes.fromhex(partes[2])
                        sr_rcv = bytes.fromhex(partes[3]) if len(partes) > 3 else os.urandom(32)
                        self._procesar_cke(c_int, cr, sr_rcv)
                        conn.sendall(b"HANDSHAKE_DONE")

                    elif cmd == 'UPLOAD':
                        nombre  = partes[1]
                        cifrado = bytes.fromhex(partes[2])
                        with self._session_lock:
                            aes_key = self._session_aes_key
                        if aes_key:
                            cipher     = AES.new(aes_key, AES.MODE_ECB)
                            descifrado = unpad_aes(cipher.decrypt(cifrado))
                            print(f"[servidor] '{nombre}': "
                                  f"{descifrado.decode('utf-8', errors='replace')[:80]}")
                            conn.sendall(b"OK")
                        else:
                            conn.sendall(b"ERROR: sin sesion")

                    else:
                        conn.sendall(b"ERROR")
        except Exception:
            pass

    def iniciar(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((config.SERVER_BIND_HOST, config.SERVER_PORT))
            srv.listen(200)
            print(f"[servidor] listo.", flush=True)
            while True:
                conn, addr = srv.accept()
                threading.Thread(
                    target=self._manejar, args=(conn, addr), daemon=True
                ).start()


if __name__ == '__main__':
    ServidorMarvin().iniciar()
