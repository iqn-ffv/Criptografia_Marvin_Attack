# Marvin Attack — CVE-2023-0361
**Criptografía — Licenciatura en Ciberseguridad — Universidad Veracruzana**

Réplica del paper: *"Everlasting ROBOT: the Marvin Attack"*, Hubert Kario, Red Hat, 2023  
IACR ePrint 2023/1442

---

## Estructura del proyecto

```
marvin_entregable/
├── config/
│   ├── .env                 ← ÚNICO archivo a editar para cambiar host/puerto/parámetros
│   └── config.py            ← carga .env, no tocar
├── src/
│   ├── servidor/
│   │   ├── servidor_marvin.py           ← servidor vulnerable (simulación funcional)
│   │   └── servidor_cve_cryptography.py ← servidor con CVE-2020-25659 real
│   ├── ataques/
│   │   ├── atacante_marvin.py           ← ataque completo: sign test + Bleichenbacher
│   │   └── cliente_marvin.py            ← cliente legítimo que el atacante intercepta
│   ├── analisis/
│   │   ├── analisis_clases.py           ← réplica Figura 1 del paper
│   │   ├── generar_probes.py            ← pre-genera ciphertexts (doble-ciego)
│   │   ├── usar_probes.py               ← mide los probes pre-generados y produce estadísticas
│   │   └── graficas_comparativas.py     ← gráficas comparativas de los tres escenarios
│   └── medicion/
│       └── medicion_scapy.py            ← medición con timestamps del kernel (alta precisión)
├── docker/
│   ├── docker-compose.yml
│   ├── gnutls/
│   │   ├── Dockerfile           ← GnuTLS 3.7.8 real (CVE-2023-0361, no parcheado)
│   │   ├── start.sh
│   │   └── atacante_gnutls.py   ← atacante con TLS real (requiere tlslite-ng)
│   └── cryptoviejo/
│       ├── Dockerfile           ← pyca/cryptography 3.1.1 (CVE-2020-25659)
│       └── servidor_cryptoviejo.py
├── resultados/              ← gráficas y logs ya generados
├── requirements.txt
└── README.md
```

---

## Instalación rápida

```bash
# Clonar o copiar la carpeta
cd marvin_entregable

# Crear entorno virtual
python3 -m venv venv
source venv/bin/activate

# Instalar dependencias
pip install -r requirements.txt

# Para el servidor CVE real (entorno separado)
python3 -m venv venv_cryptoviejo
source venv_cryptoviejo/bin/activate
pip install 'cryptography==3.1.1' pycryptodome scipy numpy matplotlib
deactivate && source venv/bin/activate
```

### Dependencias del sistema (Ubuntu/Arch)

```bash
# Ubuntu/Debian
sudo apt install python3-venv python3-pip libssl-dev build-essential

# Arch Linux
sudo pacman -S python python-pip openssl base-devel
```

---

## Configuración

Edita `config/.env` para cambiar el entorno. Para uso local en la misma máquina no hay que cambiar nada:

```env
SERVER_BIND_HOST=0.0.0.0
SERVER_HOST=127.0.0.1
SERVER_PORT=8444
N_MUESTRAS=20
N_WORKERS=1
TIMEOUT=2.0
UMBRAL_P=1e-5
N_BOOTSTRAP=10000
RSA_BITS=1024
EXTRA_DELAY_S=0.0002
```

Para usar con servidor en otra máquina (ej. red UV interna):
```env
SERVER_HOST=192.168.1.105   # IP del servidor
```

---

## Uso — Demo principal (funciona en cualquier laptop)

Necesitas tres terminales en `marvin_entregable/`.

### Terminal 1 — Servidor vulnerable

```bash
source venv/bin/activate
python src/servidor/servidor_marvin.py
```

Salida esperada:
```
[servidor] generando RSA-1024...
[servidor] RSA-1024 listo
[servidor] n = 0xced404b2...
[servidor] escuchando en 0.0.0.0:8444
[servidor] listo.
```

### Terminal 2 — Atacante (intercepta y rompe el cifrado)

```bash
source venv/bin/activate
python src/ataques/atacante_marvin.py
```

El atacante levanta un proxy MITM y espera que el cliente se conecte.

### Terminal 3 — Cliente legítimo (víctima)

```bash
source venv/bin/activate
echo "Mensaje secreto que el atacante va a descifrar" > secreto.txt
python src/ataques/cliente_marvin.py 127.0.0.1 8445 secreto.txt
```

El atacante captura el ciphertext RSA y ejecuta el loop de recuperación de clave.  
**Tiempo aproximado: 4–8 minutos** para RSA-1024.

---

## Solo detección del timing leak (~10 segundos)

```bash
# Terminal 1: servidor corriendo (ver arriba)

# Terminal 2:
source venv/bin/activate
python src/ataques/atacante_marvin.py --demo-only
```

Muestra el p-value del sign test y la mediana de diferencias sin hacer key recovery.

---

## Análisis estadístico completo — Réplica Figura 1 del paper

```bash
# Con el servidor corriendo en Terminal 1:
source venv/bin/activate
python src/analisis/analisis_clases.py --n 80
```

Genera `resultados/figura1_clases.png` con IC bootstrapped por clase de ciphertext.  
Tiempo: ~5 minutos.

---

## Workflow doble-ciego con probes pre-generados

```bash
# Con el servidor corriendo en Terminal 1:
source venv/bin/activate

# Paso 1: generar y mezclar ciphertexts (el orden de medición queda fijo)
python src/analisis/generar_probes.py --n 50 --seed 42

# Paso 2: medir todos los probes en el orden aleatorio pre-establecido
python src/analisis/usar_probes.py

# Genera:
#   resultados/probes_estadisticas.txt
#   resultados/probes_figura.png
```

---

## Gráficas comparativas de los tres escenarios

No requiere servidor corriendo (usa datos sintéticos calibrados con observaciones reales):

```bash
source venv/bin/activate
python src/analisis/graficas_comparativas.py
```

Genera en `resultados/`:
- `comparativa_gnutls_docker.png` — Docker/GnuTLS: señal 60ns enterrada en ruido 3µs
- `comparativa_cryptoviejo.png` — cryptography 3.1.1: detección OK, key recovery falla
- `comparativa_tres_escenarios.png` — comparativa lado a lado (SNR, p-value, magnitud)
- `comparativa_metodos_medicion.png` — impacto del método de medición sobre el jitter

---

## Servidor CVE-2020-25659 real (pyca/cryptography 3.1.1)

```bash
# Terminal 1 (venv con cryptography viejo):
source venv_cryptoviejo/bin/activate
CVE_PORT=8446 python src/servidor/servidor_cve_cryptography.py

# Terminal 2 (venv normal):
source venv/bin/activate
python src/ataques/atacante_marvin.py --port 8446 --demo-only
```

Debe mostrar ~7.8µs de diferencia (el paper reporta 7.5µs en i9-4790K).

---

## Docker — GnuTLS 3.7.8 real (CVE-2023-0361)

> **Nota:** El leak de GnuTLS 3.7.8 es de ~60ns. Con hardware estándar (MAD ~3µs)
> la señal no es detectable en tiempo razonable. El contenedor sirve para
> demostrar la infraestructura, no para completar el key recovery.

```bash
cd docker

# Construir imagen (tarda ~15 min, compila GnuTLS desde fuente)
docker build -t servidor-gnutls-vulnerable gnutls/

# Levantar servidor (Terminal 1)
docker run --rm -p 4433:4433 servidor-gnutls-vulnerable

# Atacante contra GnuTLS real (Terminal 2, con tlslite-ng instalado)
pip install tlslite-ng
python gnutls/atacante_gnutls.py --host 127.0.0.1 --port 4433 --n 10000 --demo
```

---

## Medición con Scapy (mayor precisión que Python puro)

Requiere permisos de red raw:

```bash
# Dar permisos (una vez)
sudo setcap cap_net_raw+eip $(which python3)
sudo setcap cap_net_raw+eip venv/bin/python3

# Con el servidor corriendo en Terminal 1:
python src/medicion/medicion_scapy.py --test --iface lo --n 100
```

Scapy reduce el jitter de medición de ~3,000ns a ~300-500ns usando timestamps del kernel,
lo que mejora la sensibilidad del sign test para señales más pequeñas.

---

## Resultados ya generados

En `resultados/` se incluyen los resultados de las corridas de prueba:

| Archivo | Descripción |
|---------|-------------|
| `resultado_ataque.txt` | Key recovery exitoso: PMS recuperado, 991 iter, 4.3 min |
| `estadisticas.txt` | Detección del timing leak: p=1.9e-6, 20/20 positivos |
| `distribucion_timing.png` | Distribuciones de timing Tipo A vs B + IC bootstrap |
| `figura1_clases.png` | Réplica Figura 1 del paper (7 clases de ciphertext) |
| `comparativa_gnutls_docker.png` | Escenario fallido: GnuTLS 12h sin resultado |
| `comparativa_cryptoviejo.png` | Escenario parcial: detección OK, recovery falla |
| `comparativa_tres_escenarios.png` | Comparativa SNR, p-value y magnitud (3 escenarios) |
| `comparativa_metodos_medicion.png` | Impacto del método de medición sobre jitter |
| `probes_figura.png` | Análisis de probes pre-generados (doble-ciego) |

---

## Dependencias principales

```
pycryptodome    RSA con backend C/GMP (bajo jitter)
scipy           wilcoxon signed-rank test
numpy           bootstrapping de la mediana
matplotlib      gráficas
scapy           medición con timestamps del kernel (opcional)
cryptography    (venv_cryptoviejo: versión 3.1.1 vulnerable)
```

---

## Parámetros del .env explicados

| Variable | Default | Descripción |
|---|---|---|
| `SERVER_HOST` | `127.0.0.1` | IP del servidor víctima |
| `SERVER_PORT` | `8444` | Puerto del servidor |
| `N_MUESTRAS` | `20` | Pares test/ref por consulta al oráculo |
| `UMBRAL_P` | `1e-5` | Umbral del paper para confirmar leak |
| `N_BOOTSTRAP` | `10000` | Remuestras para IC bootstrapped |
| `RSA_BITS` | `1024` | Tamaño de clave RSA |
| `EXTRA_DELAY_S` | `0.0002` | Amplificación de señal (0 = sin delay artificial) |
| `TIMEOUT` | `2.0` | Timeout por conexión (segundos) |

---

*Proyecto académico — no usar fuera de entornos controlados*
