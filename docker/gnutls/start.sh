#!/bin/bash
echo "=== GnuTLS vulnerable (CVE-2023-0361) ==="
/usr/local/gnutls-vulnerable/bin/gnutls-cli --version 2>/dev/null | head -1 || \
    /usr/bin/gnutls-cli --version 2>/dev/null | head -1

echo "Certificado RSA-1024:"
openssl x509 -in /server.crt -noout -text | grep -E "Public-Key|Validity|Not After"

echo ""
echo "Levantando gnutls-serv en puerto 4433..."
echo "El atacante puede conectarse con: python atacante_gnutls.py"
echo ""

# Intenta la version compilada, si falla usa la del sistema
GNUTLS_SERV=/usr/local/gnutls-vulnerable/bin/gnutls-serv
if [ ! -f "$GNUTLS_SERV" ]; then
    GNUTLS_SERV=/usr/bin/gnutls-serv
fi

exec $GNUTLS_SERV \
    --http \
    --x509keyfile /server.key \
    --x509certfile /server.crt \
    --port 4433 \
    --priority "NORMAL:-VERS-TLS1.3:+VERS-TLS1.2:+RSA" \
    --echo
