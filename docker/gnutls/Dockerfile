# CVE-2023-0361 — GnuTLS 3.7.8 (vulnerable, compilado desde fuente)
#
# GnuTLS < 3.8.0 es vulnerable al Marvin Attack. Esta imagen compila
# GnuTLS 3.7.8 desde el tarball oficial de gnupg.org SIN aplicar el
# parche del CVE-2023-0361 (que va en la version 3.8.0).
#
# El timing leak en GnuTLS 3.7.8:
#   - Viene de la normalizacion de bignums en la operacion de unblinding
#   - El resultado del unblinding tiene distinto numero de "palabras" (64 bits)
#     segun cuantos bytes cero tiene al inicio
#   - Convertir un bignum de N palabras a bytes tarda diferente segun N
#   - Esta diferencia es ~60ns en el sistema del paper
#
# IMPORTANTE: Detectar ~60ns sobre red requiere medicion con tcpdump/scapy.
# Sobre loopback con nuestro Python, necesitariamos ~100,000+ muestras.
# Este contenedor replica la INFRAESTRUCTURA del paper, no garantiza
# deteccion facil sin el hardware optimizado del paper.
#
# Uso:
#   docker build -t servidor-gnutls-vulnerable .   # tarda ~10-15 min
#   docker run --rm -p 4433:4433 servidor-gnutls-vulnerable
#
# El atacante usa atacante_gnutls.py (que envía TLS ClientKeyExchange real)

FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
ENV GNUTLS_VERSION=3.7.8

# Dependencias de compilacion de GnuTLS
RUN apt-get update && apt-get install -y \
    build-essential \
    wget \
    pkg-config \
    libgmp-dev \
    nettle-dev \
    libp11-kit-dev \
    libtasn1-6-dev \
    libunistring-dev \
    libunbound-dev \
    openssl \
    ca-certificates \
    gnutls-bin \
    python3 \
    python3-pip \
    && rm -rf /var/lib/apt/lists/*

# Genera certificado RSA-1024 para gnutls-serv
RUN openssl genrsa -out /server.key 1024 && \
    openssl req -new -x509 -key /server.key -out /server.crt -days 3650 \
    -subj "/CN=marvin-test/O=UV/C=MX" && \
    chmod 644 /server.key /server.crt

# Descarga y compila GnuTLS 3.7.8 desde fuente
# Esta es la version ANTES del parche del CVE-2023-0361 (que va en 3.8.0)
WORKDIR /build
RUN wget -q https://www.gnupg.org/ftp/gcrypt/gnutls/v3.7/gnutls-${GNUTLS_VERSION}.tar.xz && \
    tar xf gnutls-${GNUTLS_VERSION}.tar.xz && \
    cd gnutls-${GNUTLS_VERSION} && \
    ./configure \
        --prefix=/usr/local/gnutls-vulnerable \
        --disable-doc \
        --disable-tests \
        --with-included-unistring \
        --without-p11-kit \
        --disable-dependency-tracking \
        2>&1 | tail -5 && \
    make -j$(nproc) 2>&1 | tail -3 && \
    make install

# Script de inicio que levanta gnutls-serv con la version vulnerable
COPY start.sh /start.sh
RUN chmod +x /start.sh

EXPOSE 4433

# Muestra la version de GnuTLS instalada al arrancar
CMD ["/start.sh"]
