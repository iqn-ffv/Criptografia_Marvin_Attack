"""
servidor_cryptoviejo.py — Servidor vulnerable con pyca/cryptography 3.1.1
CVE-2020-25659

El timing leak REAL de esta version viene de que:
  - Padding VALIDO:   cryptography llama a OpenSSL RSA_private_decrypt con
                      RSA_PKCS1_PADDING → OpenSSL retorna el plaintext →
                      Python copia los bytes → el servidor responde HANDSHAKE_DONE

  - Padding INVALIDO: OpenSSL retorna -1 y setea el error stack →
                      cryptography lee el error con ERR_peek_last_error() →
                      crea una ValueError en Python → propagacion de exception →
                      el except: la captura → el servidor responde HANDSHAKE_DONE

La diferencia en el codigo de C (OpenSSL 1.1.1 sin parchear):
  - Path valido: RSA_private_decrypt → copia de bytes → return en Python
  - Path invalido: RSA_private_decrypt → ERR_* calls → Python exception creation

El paper midio esta diferencia como ~7.5µs en Intel 4790K.
El servidor SIEMPRE responde HANDSHAKE_DONE — sin oracle explicito.
Solo el timing del path valido vs invalido delata la vulnerabilidad.

Este servidor es CVE-2020-25659 en accion.
"""

import socket
import threading
import hashlib
import hmac as hmac_mod
import os
import sys

# cryptography 3.1.1 — la version VULNERABLE
from cryptography.hazmat.primitives.asymmetric import rsa, padding as apad
from cryptography.hazmat.backends import default_backend

HOST  = '0.0.0.0'
PORT  = int(os.environ.get('SERVER_PORT', '8445'))
BITS  = int(os.environ.get('RSA_BITS', '1024'))


def int_to_bytes(n, length):
    return n.to_bytes(length, byteorder='big')


def prf(secret, label, seed, size=48):
    result = b''
    A = label + seed
    while len(result) < size:
        A = hmac_mod.new(secret, A, hashlib.sha256).digest()
        result += hmac_mod.new(secret, A + label + seed, hashlib.sha256).digest()
    return result[:size]


class ServidorCryptoViejo:
    def __init__(self):
        print(f"[cve-2020-25659] generando RSA-{BITS}...", flush=True)
        self._privkey = rsa.generate_private_key(
            public_exponent=65537,
            key_size=BITS,
            backend=default_backend()
        )
        pub       = self._privkey.public_key()
        pub_nums  = pub.public_numbers()
        self.n    = pub_nums.n
        self.e    = pub_nums.e
        self.k    = BITS // 8
        self._lock = threading.Lock()
        self._count = 0

        # Guarda la clave privada para verificacion post-ataque
        with open('/tmp/clave_real_cve.txt', 'w') as f:
            priv_nums = self._privkey.private_numbers()
            f.write(f"n={hex(self.n)}\n")
            f.write(f"e={hex(self.e)}\n")
            f.write(f"d={hex(priv_nums.d)}\n")
            f.write(f"k={self.k}\n")

        print(f"[cve-2020-25659] RSA-{BITS} listo")
        print(f"[cve-2020-25659] n = {hex(self.n)[:32]}...")
        print(f"[cve-2020-25659] CVE-2020-25659: excepcion path vs return path")
        print(f"[cve-2020-25659] escuchando en {HOST}:{PORT}")

    def _procesar_cke(self, c_int, cr, sr):
        """
        Timing leak REAL de CVE-2020-25659:
        cryptography 3.1.1 usa RSA_PKCS1_PADDING en OpenSSL.
        Path valido: decrypt → retorna bytes → PRF
        Path invalido: decrypt → ValueError → except: → continua
        El servidor siempre responde HANDSHAKE_DONE.
        """
        ciphertext_bytes = int_to_bytes(c_int, self.k)

        try:
            # Path VALIDO: OpenSSL retorna plaintext
            # con cryptography 3.1.1 + OpenSSL 1.1.x (sin parchear):
            # RSA_private_decrypt → return plaintext → Python bytes → prf()
            plaintext = self._privkey.decrypt(ciphertext_bytes, apad.PKCS1v15())

            # PRF solo en path valido (igual que nuestro servidor Python)
            master_secret = prf(plaintext, b"master secret", cr + sr, 48)
            key_block     = prf(master_secret, b"key expansion", sr + cr, 64)
            _ = key_block[:16]

        except (ValueError, Exception):
            # Path INVALIDO: OpenSSL retorno error → ValueError creado en Python
            # Exception propagation en Python es el segundo componente del timing leak
            pass

        with self._lock:
            self._count += 1
            if self._count % 1000 == 0:
                print(f"[cve-2020-25659] {self._count:,} handshakes procesados", flush=True)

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
    ServidorCryptoViejo().iniciar()
