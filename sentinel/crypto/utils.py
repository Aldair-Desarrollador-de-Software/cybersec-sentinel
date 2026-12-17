"""Utilidades de cifrado/codificación: hashing, passwords, base64."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import string
from dataclasses import dataclass
from typing import Dict


SUPPORTED_HASHES = {
    "md5": hashlib.md5,
    "sha1": hashlib.sha1,
    "sha256": hashlib.sha256,
    "sha512": hashlib.sha512,
}


def hash_text(text: str, algorithm: str = "sha256", salt: str = "") -> str:
    """Genera hash hex de un texto con salt opcional."""
    algo = algorithm.lower()
    if algo not in SUPPORTED_HASHES:
        raise ValueError(f"Algoritmo no soportado: {algorithm}. Use: {', '.join(SUPPORTED_HASHES)}")
    data = (salt + text).encode("utf-8")
    return SUPPORTED_HASHES[algo](data).hexdigest()


def verify_hash(text: str, digest: str, algorithm: str = "sha256", salt: str = "") -> bool:
    """Verifica un texto contra un hash (comparación en tiempo constante)."""
    expected = hash_text(text, algorithm=algorithm, salt=salt)
    return hmac.compare_digest(expected, digest.lower().strip())


def generate_password(length: int = 16, use_symbols: bool = True) -> str:
    """Genera una contraseña segura aleatoria."""
    if length < 8:
        raise ValueError("La longitud mínima recomendada es 8.")
    alphabet = string.ascii_letters + string.digits
    if use_symbols:
        alphabet += "!@#$%^&*()-_=+[]{}:,.?"
    # Garantizar complejidad mínima
    required = [secrets.choice(string.ascii_lowercase),
                secrets.choice(string.ascii_uppercase),
                secrets.choice(string.digits)]
    if use_symbols:
        required.append(secrets.choice("!@#$%^&*()-_=+[]{}:,.?"))
    rest = [secrets.choice(alphabet) for _ in range(max(0, length - len(required)))]
    password_chars = required + rest
    secrets.SystemRandom().shuffle(password_chars)
    return "".join(password_chars[:length])


@dataclass
class PasswordReport:
    score: int  # 0-100
    level: str  # Muy débil / Débil / Aceptable / Fuerte / Muy fuerte
    length: int
    checks: Dict[str, bool]
    suggestions: list

    def to_dict(self) -> dict:
        return {
            "score": self.score,
            "level": self.level,
            "length": self.length,
            "checks": self.checks,
            "suggestions": self.suggestions,
        }


def password_strength(password: str) -> PasswordReport:
    """Evalúa la fortaleza de una contraseña (heurística)."""
    checks = {
        "min_length_8": len(password) >= 8,
        "length_12_plus": len(password) >= 12,
        "uppercase": bool(re.search(r"[A-Z]", password)),
        "lowercase": bool(re.search(r"[a-z]", password)),
        "digits": bool(re.search(r"\d", password)),
        "symbols": bool(re.search(r"[^A-Za-z0-9]", password)),
        "no_spaces": " " not in password,
        "no_common_pattern": password.lower() not in {
            "password", "123456", "12345678", "qwerty", "admin", "letmein",
            "welcome", "monkey", "dragon", "iloveyou", "password1",
        },
    }

    score = 0
    score += 15 if checks["min_length_8"] else 0
    score += 15 if checks["length_12_plus"] else 0
    score += 15 if checks["uppercase"] else 0
    score += 15 if checks["lowercase"] else 0
    score += 15 if checks["digits"] else 0
    score += 15 if checks["symbols"] else 0
    score += 5 if checks["no_spaces"] else 0
    score += 5 if checks["no_common_pattern"] else 0
    # penalize repeats
    if re.search(r"(.)\1{2,}", password):
        score -= 10
    if re.search(r"(012|123|234|345|456|567|678|789|abc|bcd|cde)", password.lower()):
        score -= 10
    score = max(0, min(100, score))

    if score >= 85:
        level = "Muy fuerte"
    elif score >= 70:
        level = "Fuerte"
    elif score >= 50:
        level = "Aceptable"
    elif score >= 30:
        level = "Débil"
    else:
        level = "Muy débil"

    suggestions = []
    if not checks["min_length_8"]:
        suggestions.append("Usa al menos 8 caracteres (recomendado 12+).")
    elif not checks["length_12_plus"]:
        suggestions.append("Aumenta la longitud a 12+ caracteres.")
    if not checks["uppercase"]:
        suggestions.append("Incluye letras mayúsculas.")
    if not checks["lowercase"]:
        suggestions.append("Incluye letras minúsculas.")
    if not checks["digits"]:
        suggestions.append("Incluye números.")
    if not checks["symbols"]:
        suggestions.append("Incluye símbolos especiales.")
    if not checks["no_common_pattern"]:
        suggestions.append("Evita contraseñas comunes o predecibles.")
    if re.search(r"(.)\1{2,}", password):
        suggestions.append("Evita repetir el mismo carácter muchas veces.")
    if not suggestions:
        suggestions.append("Buena contraseña. Considérate usar un gestor de contraseñas y MFA.")

    return PasswordReport(score=score, level=level, length=len(password), checks=checks, suggestions=suggestions)


def encode_base64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def decode_base64(data: str) -> str:
    return base64.b64decode(data.encode("ascii")).decode("utf-8")
