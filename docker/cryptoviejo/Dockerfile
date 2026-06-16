# CVE-2020-25659 — pyca/cryptography <= 3.1.1
#
# Esta imagen instala pyca/cryptography 3.1.1, la version VULNERABLE documentada
# en el paper de Kario (Seccion 3.2).
#
# El timing leak en esta version viene de que:
#   - Padding VALIDO:   OpenSSL retorna el plaintext → Python copia bytes → return
#   - Padding INVALIDO: OpenSSL retorna error → Python crea ValueError → exception
#
# El paper midio ~7.5µs de diferencia en Intel 4790K @ 4.4GHz con 100 muestras.
# En hardware moderno (i5 11va gen) deberia ser similar o mayor.
#
# Uso:
#   docker build -t servidor-cve-2020-25659 .
#   docker run --rm -p 8445:8445 servidor-cve-2020-25659
#
# Luego desde el atacante:
#   python atacante_marvin.py --host 127.0.0.1 --port 8445

FROM python:3.9-slim

# Instala OpenSSL 1.1.1 (version que tenia el bug, anterior al parche de 2023)
# python:3.9-slim usa OpenSSL 1.1.1 en Debian Buster
RUN apt-get update && apt-get install -y \
    libssl-dev \
    libffi-dev \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Instala cryptography 3.1.1 (vulnerable) con sus dependencias
# NOTA: requiere cffi y pycparser como build deps
RUN pip install --no-cache-dir \
    'cryptography==3.1.1' \
    'cffi==1.14.4' \
    'pycryptodome==3.20.0' \
    'pycparser==2.20'

COPY servidor_cryptoviejo.py .

EXPOSE 8445

CMD ["python", "servidor_cryptoviejo.py"]
