# Ejemplo INSEGURO a propósito (para demo del SAST / cloud audit)
# NO usar en producción.

import os
import subprocess
import pickle
import hashlib

# Hardcoded secret (mala práctica)
API_KEY = "AKIAIOSFODNN7EXAMPLE"
password = "SuperSecret123"

def run_user_command(cmd):
    # Peligroso: shell=True + input sin sanitizar
    return subprocess.call(cmd, shell=True)

def bad_hash(data):
    return hashlib.md5(data.encode()).hexdigest()

def load_session(blob):
    # Deserialización insegura
    return pickle.loads(blob)

def debug_mode():
    DEBUG = True
    return DEBUG
