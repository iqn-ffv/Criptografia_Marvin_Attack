"""
cliente_marvin.py — Cliente RSA-PKCS#1 v1.5

Realiza un handshake simplificado que replica la parte del cliente en TLS 1.2:
genera un Pre-Master Secret, lo cifra con la clave publica del servidor usando
PKCS#1 v1.5, y sube un archivo cifrado con la clave de sesion derivada.

En el escenario del ataque, este cliente se conecta al proxy MITM del atacante
en lugar del servidor real. El proxy captura el ciphertext RSA sin que el cliente
lo note y lo usa como objetivo de Bleichenbacher.

Uso: python cliente_marvin.py [host] [puerto] [archivo]
"""

import socket
import os
import sys
import hashlib
import hmac as hmac_mod
from Crypto.Cipher import AES
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import config

HOST    = sys.argv[1] if len(sys.argv) > 1 else config.SERVER_HOST
PORT    = int(sys.argv[2]) if len(sys.argv) > 2 else config.SERVER_PORT
ARCHIVO = sys.argv[3] if len(sys.argv) > 3 else None


def bytes_to_int(b):
    return int.from_bytes(b, byteorder='big')


def pad_aes(data):
    pad_len = 16 - len(data) % 16
    return data + bytes([pad_len]) * pad_len


def prf(secret, label, seed, size=48):
    """PRF de TLS 1.2 usando HMAC-SHA256 (RFC 5246, seccion 5)."""
    result = b''
    A = label + seed
    while len(result) < size:
        A = hmac_mod.new(secret, A, hashlib.sha256).digest()
        result += hmac_mod.new(secret, A + label + seed, hashlib.sha256).digest()
    return result[:size]


def cifrar_pkcs1_v15(n, e, k, mensaje):
    """Cifra `mensaje` con RSA-PKCS#1 v1.5 usando la clave publica (n, e)."""
    ps_len = k - len(mensaje) - 3
    ps = b''
    while len(ps) < ps_len:
        ps += bytes(b for b in os.urandom(ps_len * 2) if b != 0)
    bloque = b'\x00\x02' + ps[:ps_len] + b'\x00' + mensaje
    return pow(bytes_to_int(bloque), e, n)


class ClienteMarvin:
    def __init__(self):
        self.n             = None
        self.e             = None
        self.k             = None
        self.pms           = None
        self.ciphertext    = None
        self.client_random = os.urandom(32)
        self.server_random = None
        self.aes_key       = None
        self.conn          = None

    def conectar(self, host, port):
        self.conn = socket.create_connection((host, port), timeout=10)
        print(f"[cliente] conectado a {host}:{port}")

    def handshake(self):
        self.conn.sendall(b"CLIENT_HELLO")

        resp   = self.conn.recv(65536).decode()
        partes = resp.split('|')
        assert partes[0] == 'SERVER_HELLO', f"respuesta inesperada: {partes[0]}"
        self.n             = int(partes[1], 16)
        self.e             = int(partes[2], 16)
        self.k             = int(partes[3])
        self.server_random = bytes.fromhex(partes[4])
        print(f"[cliente] clave publica recibida (RSA-{self.k*8})")

        # PMS: version TLS (0x03 0x03) + 46 bytes aleatorios (RFC 5246)
        self.pms        = b'\x03\x03' + os.urandom(46)
        self.ciphertext = cifrar_pkcs1_v15(self.n, self.e, self.k, self.pms)

        msg = (f"CLIENT_KEY_EXCHANGE|{hex(self.ciphertext)}"
               f"|{self.client_random.hex()}|{self.server_random.hex()}")
        self.conn.sendall(msg.encode())

        resp = self.conn.recv(4096).decode()
        if 'HANDSHAKE_DONE' in resp:
            print("[cliente] handshake completado")
            ms           = prf(self.pms, b"master secret",
                               self.client_random + self.server_random, 48)
            key_block    = prf(ms, b"key expansion",
                               self.server_random + self.client_random, 64)
            self.aes_key = key_block[:16]
        else:
            raise RuntimeError(f"handshake fallido: {resp}")

    def subir_archivo(self, nombre, contenido):
        if not self.aes_key:
            raise RuntimeError("sin sesion establecida")
        cipher  = AES.new(self.aes_key, AES.MODE_ECB)
        cifrado = cipher.encrypt(pad_aes(contenido))
        self.conn.sendall(f"UPLOAD|{nombre}|{cifrado.hex()}".encode())
        print(f"[cliente] subiendo '{nombre}' ({len(contenido)} bytes)...")
        resp = self.conn.recv(1024).decode()
        print(f"[cliente] servidor: {resp}")

    def cerrar(self):
        if self.conn:
            self.conn.close()


def main():
    if ARCHIVO and not os.path.isfile(ARCHIVO):
        print(f"[cliente] error: archivo '{ARCHIVO}' no encontrado")
        sys.exit(1)

    print(f"[cliente] conectando a {HOST}:{PORT}...")
    cliente = ClienteMarvin()
    cliente.conectar(HOST, PORT)
    cliente.handshake()

    if ARCHIVO:
        with open(ARCHIVO, 'rb') as f:
            contenido = f.read()
        nombre = os.path.basename(ARCHIVO)
    else:
        contenido = b"mensaje secreto de prueba"
        nombre    = "secreto.txt"

    cliente.subir_archivo(nombre, contenido)
    print(f"[cliente] PMS: {cliente.pms.hex()}")
    cliente.cerrar()


if __name__ == '__main__':
    main()
