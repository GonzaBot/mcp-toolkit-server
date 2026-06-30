"""Herramientas de ciberseguridad ofensiva/defensiva básica.

USO ÉTICO: estas herramientas deben usarse únicamente sobre sistemas
propios o con autorización explícita del propietario. Escanear sistemas
de terceros sin permiso puede ser ilegal según la jurisdicción.
"""

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

PUERTOS_COMUNES = {
    # Acceso remoto
    21:   "FTP",
    22:   "SSH",
    23:   "Telnet",
    3389: "RDP",
    5900: "VNC",
    # Web
    80:   "HTTP",
    443:  "HTTPS",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    8888: "HTTP-Dev",
    # Mail
    25:   "SMTP",
    465:  "SMTPS",
    587:  "SMTP-Submission",
    110:  "POP3",
    995:  "POP3S",
    143:  "IMAP",
    993:  "IMAPS",
    # DNS / Red
    53:   "DNS",
    67:   "DHCP",
    123:  "NTP",
    # Bases de datos
    1433: "MSSQL",
    1521: "Oracle DB",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
    # Contenedores / DevOps
    2375: "Docker (inseguro)",
    2376: "Docker TLS",
    6443: "Kubernetes API",
    # Otros servicios comunes
    111:  "RPC",
    135:  "MS-RPC",
    139:  "NetBIOS",
    445:  "SMB",
    9200: "Elasticsearch",
    9300: "Elasticsearch cluster",
    11211: "Memcached",
    5672:  "AMQP (RabbitMQ)",
    15672: "RabbitMQ Management",
    2181:  "Zookeeper",
}

PUERTOS_CRITICOS = {2375, 6379, 9200, 27017, 11211, 23, 445, 139}


def _probar_puerto(host: str, puerto: int, timeout: float) -> tuple[int, bool]:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        conectado = sock.connect_ex((host, puerto)) == 0
    return puerto, conectado


def escanear_puertos(host: str, timeout: float = 0.5) -> str:
    """Escanea los puertos TCP más comunes de un host y detecta servicios peligrosos expuestos.

    Escanea ~35 puertos en paralelo incluyendo: web, SSH, bases de datos, Docker,
    Kubernetes, SMB, Redis, MongoDB, Elasticsearch, y otros servicios críticos.
    Usa únicamente sobre hosts propios o con autorización explícita.

    Args:
        host: dirección IP o dominio a escanear (ej: "192.168.1.1", "miservidor.com")
        timeout: tiempo de espera por puerto en segundos (default: 0.5)
    """
    try:
        ip = socket.gethostbyname(host)
    except socket.gaierror:
        return f"Error: no se pudo resolver el host '{host}'."

    timeout = max(0.1, min(5.0, timeout))

    abiertos: list[tuple[int, str]] = []
    with ThreadPoolExecutor(max_workers=40) as ex:
        futuros = {ex.submit(_probar_puerto, ip, p, timeout): p for p in PUERTOS_COMUNES}
        for futuro in as_completed(futuros):
            puerto, esta_abierto = futuro.result()
            if esta_abierto:
                abiertos.append((puerto, PUERTOS_COMUNES[puerto]))

    abiertos.sort(key=lambda x: x[0])

    if not abiertos:
        return f"Escaneo completo — {host} ({ip})\nNo se encontraron puertos comunes abiertos."

    lineas = [f"Escaneo de puertos — {host} ({ip})", f"Puertos abiertos: {len(abiertos)}", ""]

    criticos_encontrados = []
    for puerto, servicio in abiertos:
        alerta = " ← CRÍTICO: servicio inseguro/expuesto" if puerto in PUERTOS_CRITICOS else ""
        lineas.append(f"  {puerto:5}/tcp  {servicio}{alerta}")
        if puerto in PUERTOS_CRITICOS:
            criticos_encontrados.append((puerto, servicio))

    if criticos_encontrados:
        lineas += ["", "SERVICIOS DE ALTO RIESGO DETECTADOS:"]
        consejos = {
            2375:  "Docker sin TLS expuesto — permite control total del host. Deshabilitar o restringir con firewall.",
            6379:  "Redis sin autenticación — expone toda la caché/BD. Activar requirepass y bindear a loopback.",
            9200:  "Elasticsearch sin autenticación — expone todos los datos. Habilitar X-Pack Security.",
            27017: "MongoDB sin autenticación — expone toda la base de datos. Habilitar auth y TLS.",
            11211: "Memcached expuesto — puede usarse para amplificación DDoS. Bindear a loopback.",
            23:    "Telnet activo — protocolo sin cifrado. Migrar a SSH.",
            445:   "SMB expuesto a internet — vector de ransomware (WannaCry, etc.). Bloquear en firewall.",
            139:   "NetBIOS expuesto — información de red filtrada. Deshabilitar o filtrar.",
        }
        for puerto, servicio in criticos_encontrados:
            consejo = consejos.get(puerto, "Revisar exposición.")
            lineas.append(f"  Puerto {puerto} ({servicio}): {consejo}")

    return "\n".join(lineas)


def verificar_fortaleza_password(password: str) -> str:
    """Evalúa la fortaleza de una contraseña con análisis detallado de seguridad.

    No almacena ni transmite la contraseña. Evalúa: longitud, diversidad de caracteres,
    patrones débiles comunes y entropía estimada.

    Args:
        password: la contraseña a evaluar
    """
    import math

    puntaje = 0
    sugerencias = []
    advertencias = []

    # Longitud
    largo = len(password)
    if largo >= 20:
        puntaje += 3
    elif largo >= 12:
        puntaje += 2
    elif largo >= 8:
        puntaje += 1
    else:
        sugerencias.append(f"Muy corta ({largo} caracteres) — mínimo recomendado: 12")

    # Diversidad de caracteres
    tiene_lower = any(c.islower() for c in password)
    tiene_upper = any(c.isupper() for c in password)
    tiene_digit = any(c.isdigit() for c in password)
    tiene_symbol = any(not c.isalnum() for c in password)

    if tiene_lower:
        puntaje += 1
    if tiene_upper:
        puntaje += 1
    else:
        sugerencias.append("Sin mayúsculas")
    if tiene_digit:
        puntaje += 1
    else:
        sugerencias.append("Sin números")
    if tiene_symbol:
        puntaje += 2
    else:
        sugerencias.append("Sin símbolos especiales (!@#$%...)")

    # Patrones débiles comunes
    patrones_debiles = [
        "123", "abc", "qwerty", "password", "pass", "admin",
        "1234", "12345", "111", "000", "aaa",
    ]
    pwd_lower = password.lower()
    for patron in patrones_debiles:
        if patron in pwd_lower:
            advertencias.append(f"Contiene patrón débil: '{patron}'")
            puntaje -= 1
            break

    # Repetición excesiva
    if largo > 0 and len(set(password)) / largo < 0.4:
        advertencias.append("Alta repetición de caracteres")
        puntaje -= 1

    puntaje = max(0, min(8, puntaje))

    # Entropía estimada
    charset_size = 0
    if tiene_lower: charset_size += 26
    if tiene_upper: charset_size += 26
    if tiene_digit: charset_size += 10
    if tiene_symbol: charset_size += 32
    entropia = math.log2(charset_size ** largo) if charset_size > 0 and largo > 0 else 0

    nivel_map = {0: "Muy débil", 1: "Muy débil", 2: "Débil", 3: "Débil",
                 4: "Moderada", 5: "Buena", 6: "Fuerte", 7: "Muy fuerte", 8: "Excelente"}
    nivel = nivel_map.get(puntaje, "Excelente")

    lineas = [
        f"Análisis de contraseña",
        f"Fortaleza: {nivel} ({puntaje}/8 puntos)",
        f"Longitud:  {largo} caracteres",
        f"Entropía:  ~{entropia:.0f} bits",
        "",
        f"Composición:",
        f"  Minúsculas: {'Sí' if tiene_lower else 'No'}",
        f"  Mayúsculas: {'Sí' if tiene_upper else 'No'}",
        f"  Números:    {'Sí' if tiene_digit else 'No'}",
        f"  Símbolos:   {'Sí' if tiene_symbol else 'No'}",
    ]

    if advertencias:
        lineas += ["", "Advertencias:"] + [f"  ⚠  {a}" for a in advertencias]
    if sugerencias:
        lineas += ["", "Sugerencias:"] + [f"  → {s}" for s in sugerencias]

    return "\n".join(lineas)
