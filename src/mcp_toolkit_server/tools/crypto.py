"""Herramientas criptográficas: hashing, codificación, análisis de tokens y generación de secretos."""

import base64
import hashlib
import json
import secrets
import string
from datetime import datetime, timezone


def generar_password_seguro(
    longitud: int = 16,
    mayusculas: bool = True,
    numeros: bool = True,
    simbolos: bool = True,
) -> str:
    """Genera una contraseña criptográficamente segura usando secrets.

    Args:
        longitud: número de caracteres (entre 8 y 128)
        mayusculas: incluir letras mayúsculas
        numeros: incluir dígitos 0-9
        simbolos: incluir símbolos especiales (!@#$%^&*...)
    """
    longitud = max(8, min(128, longitud))

    charset = string.ascii_lowercase
    required = [secrets.choice(string.ascii_lowercase)]

    if mayusculas:
        charset += string.ascii_uppercase
        required.append(secrets.choice(string.ascii_uppercase))
    if numeros:
        charset += string.digits
        required.append(secrets.choice(string.digits))
    if simbolos:
        syms = "!@#$%^&*()-_=+[]{}|;:,.<>?"
        charset += syms
        required.append(secrets.choice(syms))

    relleno = [secrets.choice(charset) for _ in range(longitud - len(required))]
    chars = required + relleno
    secrets.SystemRandom().shuffle(chars)
    password = "".join(chars)

    # Evaluar la fortaleza de lo generado
    bits = len(charset) ** longitud
    entropia = bits.bit_length()

    return (
        f"Contraseña generada:\n  {password}\n"
        f"\nCaracterísticas:\n"
        f"  Longitud:  {longitud} caracteres\n"
        f"  Charset:   {len(charset)} símbolos únicos\n"
        f"  Entropía:  ~{entropia} bits\n"
        f"  Seguridad: {'Excelente' if entropia > 80 else 'Muy buena' if entropia > 60 else 'Buena'}"
    )


def calcular_hash_texto(texto: str, algoritmo: str = "sha256") -> str:
    """Calcula el hash de un texto. Útil para verificar integridad o comparar valores.

    Args:
        texto: el texto a hashear
        algoritmo: sha256, sha512, sha1, md5, blake2b
    """
    try:
        hasher = hashlib.new(algoritmo)
    except ValueError:
        soportados = ["sha256", "sha512", "sha1", "md5", "blake2b", "sha3_256"]
        return f"Algoritmo '{algoritmo}' no soportado.\nDisponibles: {', '.join(soportados)}"

    hasher.update(texto.encode("utf-8"))
    digest = hasher.hexdigest()
    return (
        f"Hash {algoritmo.upper()}\n"
        f"Input:  {texto!r}\n"
        f"Output: {digest}"
    )


def analizar_jwt(token: str) -> str:
    """Decodifica el header y payload de un JWT sin verificar la firma.

    Detecta: tokens expirados, algoritmo 'none', algoritmos simétricos vs asimétricos,
    claims de seguridad relevantes.

    Args:
        token: JWT en formato header.payload.signature
    """
    token = token.strip()
    partes = token.split(".")

    if len(partes) != 3:
        return (
            "Error: formato JWT inválido.\n"
            "Se esperan exactamente 3 partes separadas por '.' (header.payload.signature)."
        )

    def b64_decode(part: str) -> dict:
        pad = 4 - len(part) % 4
        part += "=" * (pad % 4)
        raw = base64.urlsafe_b64decode(part)
        return json.loads(raw)

    try:
        header = b64_decode(partes[0])
    except Exception as e:
        return f"Error decodificando el header JWT: {e}"

    try:
        payload = b64_decode(partes[1])
    except Exception as e:
        return f"Error decodificando el payload JWT: {e}"

    alertas = []
    info = []

    alg = header.get("alg", "")
    if alg == "none":
        alertas.append("CRÍTICO: algoritmo 'none' — el token no tiene firma. Posible bypass de autenticación.")
    elif alg in ("HS256", "HS384", "HS512"):
        info.append(f"Algoritmo {alg} (simétrico HMAC — misma clave para firmar y verificar)")
    elif alg in ("RS256", "RS384", "RS512", "ES256", "ES384", "ES512"):
        info.append(f"Algoritmo {alg} (asimétrico — clave privada firma, pública verifica)")
    else:
        info.append(f"Algoritmo: {alg}")

    now = datetime.now(timezone.utc)

    if "exp" in payload:
        exp_dt = datetime.fromtimestamp(payload["exp"], tz=timezone.utc)
        if exp_dt < now:
            alertas.append(f"TOKEN EXPIRADO — venció el {exp_dt.strftime('%Y-%m-%d %H:%M UTC')}")
        else:
            dias = (exp_dt - now).days
            info.append(f"Expira: {exp_dt.strftime('%Y-%m-%d %H:%M UTC')} (en {dias} días)")
    else:
        alertas.append("Sin campo 'exp' — el token no expira nunca.")

    if "iat" in payload:
        iat_dt = datetime.fromtimestamp(payload["iat"], tz=timezone.utc)
        info.append(f"Emitido: {iat_dt.strftime('%Y-%m-%d %H:%M UTC')}")

    if "nbf" in payload:
        nbf_dt = datetime.fromtimestamp(payload["nbf"], tz=timezone.utc)
        if nbf_dt > now:
            alertas.append(f"Token aún no válido — activo desde {nbf_dt.strftime('%Y-%m-%d %H:%M UTC')}")

    # Claims de identidad relevantes
    for claim in ("sub", "iss", "aud", "jti", "email", "role", "roles", "scope", "permissions"):
        if claim in payload:
            info.append(f"Claim '{claim}': {payload[claim]}")

    lineas = [
        "=== Análisis JWT ===",
        "",
        "--- Header ---",
        json.dumps(header, indent=2),
        "",
        "--- Payload ---",
        json.dumps(payload, indent=2, default=str),
    ]

    if info:
        lineas += ["", "--- Info ---"] + [f"  {i}" for i in info]

    if alertas:
        lineas += ["", "--- ALERTAS ---"] + [f"  ⚠  {a}" for a in alertas]

    lineas.append("\n[La firma NO fue verificada — se necesita la clave secreta/pública para eso]")

    return "\n".join(lineas)


def codificar_base64(texto: str, url_safe: bool = False) -> str:
    """Codifica un texto en Base64 (standard o URL-safe).

    Args:
        texto: texto a codificar
        url_safe: usar variante URL-safe (reemplaza +/ por -_ sin padding)
    """
    raw = texto.encode("utf-8")
    if url_safe:
        encoded = base64.urlsafe_b64encode(raw).decode("ascii")
        variante = "URL-safe"
    else:
        encoded = base64.b64encode(raw).decode("ascii")
        variante = "standard"

    return (
        f"Base64 {variante}\n"
        f"Input:  {texto!r}\n"
        f"Output: {encoded}"
    )


def decodificar_base64(texto: str) -> str:
    """Decodifica un texto en Base64 (soporta standard y URL-safe, con o sin padding).

    Args:
        texto: texto en Base64 a decodificar
    """
    texto = texto.strip()
    pad = 4 - len(texto) % 4
    padded = texto + "=" * (pad % 4)

    try:
        decoded = base64.urlsafe_b64decode(padded)
    except Exception as e:
        return f"Error al decodificar Base64: {e}"

    try:
        result = decoded.decode("utf-8")
        return (
            f"Base64 decodificado\n"
            f"Input:  {texto!r}\n"
            f"Output: {result}"
        )
    except UnicodeDecodeError:
        return (
            f"Base64 decodificado (binario)\n"
            f"Input:   {texto!r}\n"
            f"Hex:     {decoded.hex()}\n"
            f"Bytes:   {len(decoded)}"
        )


def generar_token_aleatorio(longitud: int = 32, formato: str = "hex") -> str:
    """Genera un token criptográficamente seguro para usar como API key, secret, session ID, etc.

    Args:
        longitud: longitud en bytes (16-256). El output en hex tendrá el doble de caracteres.
        formato: 'hex', 'base64', o 'urlsafe'
    """
    longitud = max(16, min(256, longitud))
    token_bytes = secrets.token_bytes(longitud)

    formato = formato.lower()
    if formato == "hex":
        token_str = token_bytes.hex()
        fmt_label = "hex"
    elif formato == "base64":
        token_str = base64.b64encode(token_bytes).decode()
        fmt_label = "base64"
    elif formato == "urlsafe":
        token_str = base64.urlsafe_b64encode(token_bytes).rstrip(b"=").decode()
        fmt_label = "base64 URL-safe"
    else:
        return f"Formato '{formato}' no soportado. Usar: hex, base64, urlsafe"

    return (
        f"Token aleatorio ({fmt_label}, {longitud} bytes de entropía):\n"
        f"  {token_str}\n"
        f"\nLongitud del token: {len(token_str)} caracteres\n"
        f"Entropía: {longitud * 8} bits"
    )
