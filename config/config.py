# config.py — carga .env y expone constantes de configuracion
# Modificar solo el .env para cambiar entre entornos (local, red UV, nube)
import os
from pathlib import Path

_env = Path(__file__).parent / '.env'
if _env.exists():
    for _line in _env.read_text().splitlines():
        _line = _line.strip()
        if _line and not _line.startswith('#') and '=' in _line:
            _k, _v = _line.split('=', 1)
            os.environ.setdefault(_k.strip(), _v.strip())

SERVER_BIND_HOST = os.environ.get('SERVER_BIND_HOST', '0.0.0.0')
SERVER_HOST      = os.environ.get('SERVER_HOST',      '127.0.0.1')
SERVER_PORT      = int(os.environ.get('SERVER_PORT',  '8444'))

N_MUESTRAS    = int(os.environ.get('N_MUESTRAS',    '1000'))
N_WORKERS     = int(os.environ.get('N_WORKERS',     '20'))
N_WORKERS_BB  = int(os.environ.get('N_WORKERS_BB',  '4'))
TIMEOUT       = float(os.environ.get('TIMEOUT',     '2.0'))
UMBRAL_P      = float(os.environ.get('UMBRAL_P',    '1e-5'))
N_BOOTSTRAP   = int(os.environ.get('N_BOOTSTRAP',   '10000'))

RSA_BITS      = int(os.environ.get('RSA_BITS',       '1024'))
EXTRA_DELAY_S = float(os.environ.get('EXTRA_DELAY_S', '0.0002'))
