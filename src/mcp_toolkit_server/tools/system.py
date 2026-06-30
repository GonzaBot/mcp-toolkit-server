"""Herramientas relacionadas con información del sistema."""

import platform
import shutil
from datetime import datetime, timezone


def info_sistema() -> str:
    """Devuelve información básica del sistema operativo donde corre el servidor."""
    return (
        f"Sistema: {platform.system()}\n"
        f"Versión: {platform.version()}\n"
        f"Arquitectura: {platform.machine()}\n"
        f"Python: {platform.python_version()}\n"
        f"Hora UTC: {datetime.now(timezone.utc).isoformat()}"
    )


def espacio_disco(ruta: str = "/") -> str:
    """Devuelve el espacio total, usado y libre (en GB) de una ruta del sistema.

    Args:
        ruta: ruta del sistema de archivos a inspeccionar (por defecto "/")
    """
    try:
        total, usado, libre = shutil.disk_usage(ruta)
    except FileNotFoundError:
        return f"Error: la ruta '{ruta}' no existe."

    gb = 1024 ** 3
    return (
        f"Ruta: {ruta}\n"
        f"Total: {total / gb:.2f} GB\n"
        f"Usado: {usado / gb:.2f} GB\n"
        f"Libre: {libre / gb:.2f} GB"
    )
