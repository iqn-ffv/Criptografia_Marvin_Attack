#!/usr/bin/env python3
"""
servidor_cve_cryptography.py — Servidor con pyca/cryptography 3.1.1 (CVE-2020-25659)

Ejecutar con el venv que tiene la version vieja:
  source venv_cryptoviejo/bin/activate
  python servidor_cve_cryptography.py

El timing leak de esta version:
  - cryptography 3.1.1 llama a OpenSSL RSA_private_decrypt con RSA_PKCS1_PADDING
  - Si el padding es VALIDO:   OpenSSL retorna plaintext → Python copia bytes → PRF
  - Si el padding es INVALIDO: OpenSSL setea error stack → cryptography crea ValueError
                               → propagacion de exception en Python → except: → continua

A diferencia de nuestro servidor_marvin.py (que usa PyCryptodome + PRF manual),
ESTE servidor usa directamente el API vulnerable de cryptography 3.1.1.
El timing leak viene de:
  1. El camino de excepcion de Python (ValueError creation + propagation)
  2. El procesamiento diferencial de OpenSSL al manejar errores de padding

Puerto: 8446 (distinto de servidor_marvin.py:8444)
"""

import socket
import threading
import hashlib
import hmac as hmac_mod
import os
import sys
from pathlib import Path

# Verifica que estamos usando la version vulnerable
try:
    import cryptography
    version = tuple(int(x) for x in cryptography.__version__.split('.')[:2])
    if version >= (3, 2):
        print(f"ADVERTENCIA: cryptography {cryptography.__version__} puede no ser vulnerable.")
        print(f"Usa venv_cryptoviejo: source venv_cryptoviejo/bin/activate")
        print(f"CVE-2020-25659 afecta a versiones <= 3.1.1")
    else:
        print(f"[cve] cryptography {cryptography.__version__} — version VULNERABLE instalada")
except ImportError:
    print("ERROR: cryptography no instalado")
    sys.exit(1)

from cryptography.hazmat.primitives.asymmetric import rsa, padding as apad
from cryptography.hazmat.backends import default_backend
from Crypto.Cipher import AES

# Puerto configurable, distinto al servidor_marvin.py
HOST = os.environ.get('CVE_HOST', '0.0.0.0')
PORT = int(os.environ.get('CVE_PORT', '8446'))
BITS = int(os.environ.get('RSA_BITS', '1024'))

RESULTADOS = Path(__file__).parent / 'resultados'


def int_to_bytes(n, length):
    return n.to_bytes(length, byteorder='big')

def pad_aes(data):
    pad_len = 16 - len(data) % 16
    return data + bytes([pad_len]) * pad_len

def unpad_aes(data):
    return data[:-data[-1]]

def prf(secret, label, seed, size=48):
    result = b''
    A = label + seed
    while len(result) < size:
        A = hmac_mod.new(secret, A, hashlib.sha256).digest()
        result += hmac_mod.new(secret, A + label + seed, hashlib.sha256).digest()
    return result[:size]


class ServidorCVECryptography:
    def __init__(self):
        print(f"[cve-2020-25659] generando RSA-{BITS}...", flush=True)
        self._privkey = rsa.generate_private_key(
            public_exponent=65537,
            key_size=BITS,
            backend=default_backend()
        )
        pub      = self._privkey.public_key()
        pub_nums = pub.public_numbers()
        self.n   = pub_nums.n
        self.e   = pub_nums.e
        self.k   = BITS // 8

        self._lock      = threading.Lock()
        self._consultas = 0
        self._session_key = None

        self._guardar_clave()
        print(f"[cve-2020-25659] RSA-{BITS} listo")
        print(f"[cve-2020-25659] n = {hex(self.n)[:32]}...")
        print(f"[cve-2020-25659] usando cryptography {cryptography.__version__} (vulnerable)")
        print(f"[cve-2020-25659] timing leak: excepcion Python path vs return path")
        print(f"[cve-2020-25659] escuchando en {HOST}:{PORT}")

    def _guardar_clave(self):
        RESULTADOS.mkdir(exist_ok=True)
        ruta = RESULTADOS / 'clave_real_cve_cryptography.txt'
        priv_nums = self._privkey.private_numbers()
        with open(ruta, 'w') as f:
            f.write(f"n={hex(self.n)}\n")
            f.write(f"e={hex(self.e)}\n")
            f.write(f"d={hex(priv_nums.d)}\n")
            f.write(f"k={self.k}\n")
        print(f"[cve-2020-25659] clave guardada en {ruta}")

    def _procesar_cke(self, c_int, cr, sr):
        """
        Timing leak REAL de CVE-2020-25659.

        cryptography 3.1.1 con OpenSSL:
          Path VALIDO:   RSA_private_decrypt → Python bytes copy → prf() → return
          Path INVALIDO: RSA_private_decrypt(-1) → ERR_peek_last_error() →
                         ValueError.__init__ → exception propagation → except

        El servidor SIEMPRE responde HANDSHAKE_DONE.
        Solo el timing revela la diferencia.
        """
        ciphertext_bytes = int_to_bytes(c_int, self.k)

        try:
            # cryptography 3.1.1: llama a OpenSSL RSA_private_decrypt con RSA_PKCS1_PADDING
            # Path valido: OpenSSL descifra y retorna el plaintext
            plaintext = self._privkey.decrypt(ciphertext_bytes, apad.PKCS1v15())

            # PRF solo en path valido — como hace un servidor TLS real
            master_secret = prf(plaintext, b"master secret", cr + sr, 48)
            key_block     = prf(master_secret, b"key expansion", sr + cr, 64)
            with self._lock:
                self._session_key = key_block[:16]

        except (ValueError, Exception):
            # Path invalido: OpenSSL retorno -1, cryptography creo ValueError
            # El tiempo de llegar aqui ES el timing leak
            pass

        with self._lock:
            self._consultas += 1
            if self._consultas % 1000 == 0:
                print(f"[cve-2020-25659] {self._consultas:,} handshakes procesados", flush=True)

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
                        resp = (f"SERVER_HELLO|{hex(self.n)}|{hex(self.e)}"
                                f"|{self.k}|{sr.hex()}")
                        conn.sendall(resp.encode())

                    elif cmd == 'CLIENT_KEY_EXCHANGE':
                        c_int = int(partes[1], 16)
                        cr    = bytes.fromhex(partes[2])
                        sr    = bytes.fromhex(partes[3]) if len(partes) > 3 else os.urandom(32)
                        self._procesar_cke(c_int, cr, sr)
                        conn.sendall(b"HANDSHAKE_DONE")

                    elif cmd == 'UPLOAD':
                        nombre  = partes[1]
                        cifrado = bytes.fromhex(partes[2])
                        with self._lock:
                            aes_key = self._session_key
                        if aes_key:
                            cipher     = AES.new(aes_key, AES.MODE_ECB)
                            descifrado = unpad_aes(cipher.decrypt(cifrado))
                            print(f"[cve-2020-25659] '{nombre}': "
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
            srv.bind((HOST, PORT))
            srv.listen(200)
            print(f"[cve-2020-25659] listo.", flush=True)
            while True:
                conn, addr = srv.accept()
                t = threading.Thread(
                    target=self._manejar, args=(conn, addr), daemon=True
                )
                t.start()


if __name__ == '__main__':
    ServidorCVECryptography().iniciar()
