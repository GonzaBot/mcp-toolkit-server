"""Herramientas relacionadas con archivos."""

import hashlib
import os


def calcular_hash(ruta_archivo: str, algoritmo: str = "sha256") -> str:
    """Calcula el hash de un archivo (útil para verificar integridad).

    Args:
        ruta_archivo: ruta absoluta o relativa al archivo
        algoritmo: algoritmo de hash a usar (sha256, sha1, md5)
    """
    if not os.path.isfile(ruta_archivo):
        return f"Error: el archivo '{ruta_archivo}' no existe."

    try:
        hasher = hashlib.new(algoritmo)
    except ValueError:
        return f"Error: algoritmo '{algoritmo}' no soportado."

    with open(ruta_archivo, "rb") as f:
        for bloque in iter(lambda: f.read(8192), b""):
            hasher.update(bloque)

    return f"{algoritmo.upper()}({ruta_archivo}) = {hasher.hexdigest()}"


def listar_directorio(ruta: str = ".") -> str:
    """Lista los archivos y carpetas de un directorio dado.

    Args:
        ruta: ruta del directorio a listar (por defecto el directorio actual)
    """
    if not os.path.isdir(ruta):
        return f"Error: '{ruta}' no es un directorio válido."

    entradas = sorted(os.listdir(ruta))
    if not entradas:
        return f"El directorio '{ruta}' está vacío."

    lineas = []
    for entrada in entradas:
        ruta_completa = os.path.join(ruta, entrada)
        tipo = "DIR " if os.path.isdir(ruta_completa) else "FILE"
        lineas.append(f"[{tipo}] {entrada}")

    return "\n".join(lineas)
