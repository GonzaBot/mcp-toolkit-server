"""Punto de entrada del servidor MCP.

Registra todas las herramientas disponibles y arranca el servidor
usando el transporte stdio, compatible con Claude Desktop y Claude Code.
"""

from mcp.server.fastmcp import FastMCP

from mcp_toolkit_server.tools import crypto, files, network, security, system

mcp = FastMCP(
    name="mcp-toolkit-server",
    instructions=(
        "Servidor de herramientas de sistema, archivos, red y ciberseguridad. "
        "Incluye: inspección SSL, auditoría de headers HTTP, peticiones HTTP, "
        "consultas DNS, WHOIS, escaneo de puertos, análisis de JWT, generación "
        "de contraseñas y tokens seguros, hashing, codificación Base64. "
        "Usar las herramientas de escaneo de red únicamente sobre hosts propios "
        "o con autorización explícita del propietario."
    ),
)


# --- Sistema -------------------------------------------------------------------

@mcp.tool()
def info_sistema() -> str:
    """Devuelve información del sistema operativo: SO, versión, arquitectura y Python."""
    return system.info_sistema()


@mcp.tool()
def espacio_disco(ruta: str = "/") -> str:
    """Devuelve el espacio total, usado y libre (en GB) de una ruta del sistema.

    Args:
        ruta: ruta del sistema de archivos a inspeccionar
    """
    return system.espacio_disco(ruta)


# --- Archivos ------------------------------------------------------------------

@mcp.tool()
def calcular_hash(ruta_archivo: str, algoritmo: str = "sha256") -> str:
    """Calcula el hash (sha256, sha1, md5) de un archivo para verificar su integridad.

    Args:
        ruta_archivo: ruta al archivo
        algoritmo: algoritmo de hash a usar (sha256, sha1, md5)
    """
    return files.calcular_hash(ruta_archivo, algoritmo)


@mcp.tool()
def listar_directorio(ruta: str = ".") -> str:
    """Lista los archivos y subdirectorios de una carpeta.

    Args:
        ruta: ruta del directorio a listar
    """
    return files.listar_directorio(ruta)


# --- Red y reconocimiento web --------------------------------------------------

@mcp.tool()
def verificar_certificado_ssl(dominio: str, puerto: int = 443) -> str:
    """Inspecciona el certificado SSL/TLS de un dominio.

    Devuelve: estado de validez, días hasta expiración, protocolo, cifrado,
    emisor (CA), organización, fechas y Subject Alternative Names (SANs).
    Detecta certificados expirados o próximos a vencer.

    Args:
        dominio: hostname a inspeccionar (ej: "google.com", "miservidor.com")
        puerto: puerto HTTPS (por defecto 443)
    """
    return network.verificar_certificado_ssl(dominio, puerto)


@mcp.tool()
def verificar_headers_seguridad(url: str) -> str:
    """Audita los HTTP security headers de una URL y puntúa su nivel de seguridad.

    Verifica: HSTS, Content-Security-Policy, X-Frame-Options,
    X-Content-Type-Options, Referrer-Policy, Permissions-Policy.
    Detecta fugas de información (Server, X-Powered-By).

    Args:
        url: URL a auditar (ej: "https://miapp.com" o directamente "miapp.com")
    """
    return network.verificar_headers_seguridad(url)


@mcp.tool()
def hacer_request_http(
    url: str,
    metodo: str = "GET",
    headers_json: str = "{}",
    body: str = "",
    timeout: int = 10,
) -> str:
    """Realiza una petición HTTP completa y devuelve status, headers y body.

    Útil para probar APIs REST, analizar respuestas de endpoints,
    o debuggear servicios web directamente desde la conversación.

    Args:
        url: URL de destino
        metodo: método HTTP — GET, POST, PUT, DELETE, HEAD, PATCH, OPTIONS
        headers_json: headers adicionales como JSON (ej: '{"Authorization":"Bearer tok"}')
        body: cuerpo de la petición (JSON string para POST/PUT/PATCH)
        timeout: tiempo de espera en segundos (1-60)
    """
    return network.hacer_request_http(url, metodo, headers_json, body, timeout)


@mcp.tool()
def consultar_dns(dominio: str, tipo: str = "A") -> str:
    """Realiza consultas DNS para un dominio.

    Soporta registros: A (IPv4), AAAA (IPv6), MX (mail), NS (nameservers),
    TXT (SPF, DKIM, verificación), CNAME (alias).

    Args:
        dominio: dominio a consultar (ej: "google.com")
        tipo: tipo de registro DNS — A, AAAA, MX, NS, TXT, CNAME
    """
    return network.consultar_dns(dominio, tipo)


@mcp.tool()
def whois_dominio(dominio: str) -> str:
    """Consulta información WHOIS de un dominio.

    Devuelve: registrante, registrador, fechas de creación/expiración/actualización,
    nameservers y estado del dominio.

    Args:
        dominio: dominio a consultar (ej: "google.com", "openai.com")
    """
    return network.whois_dominio(dominio)


# --- Ciberseguridad ------------------------------------------------------------

@mcp.tool()
def escanear_puertos(host: str, timeout: float = 0.5) -> str:
    """Escanea ~35 puertos TCP comunes de un host. Solo sobre sistemas propios o autorizados.

    Detecta servicios web, SSH, bases de datos, Docker, Kubernetes, SMB, Redis,
    MongoDB, Elasticsearch y otros. Marca servicios de alto riesgo con consejos.

    Args:
        host: dirección IP o dominio a escanear (ej: "192.168.1.1", "miservidor.com")
        timeout: tiempo de espera por puerto en segundos (default: 0.5)
    """
    return security.escanear_puertos(host, timeout)


@mcp.tool()
def verificar_fortaleza_password(password: str) -> str:
    """Evalúa la fortaleza de una contraseña con análisis de entropía y patrones débiles.

    No almacena ni transmite la contraseña. Evalúa: longitud, diversidad de caracteres,
    patrones débiles comunes, repetición y entropía estimada en bits.

    Args:
        password: la contraseña a evaluar
    """
    return security.verificar_fortaleza_password(password)


# --- Criptografía y codificación -----------------------------------------------

@mcp.tool()
def generar_password_seguro(
    longitud: int = 16,
    mayusculas: bool = True,
    numeros: bool = True,
    simbolos: bool = True,
) -> str:
    """Genera una contraseña criptográficamente segura usando el módulo secrets de Python.

    Args:
        longitud: número de caracteres (entre 8 y 128, default: 16)
        mayusculas: incluir letras mayúsculas
        numeros: incluir dígitos 0-9
        simbolos: incluir símbolos especiales (!@#$%...)
    """
    return crypto.generar_password_seguro(longitud, mayusculas, numeros, simbolos)


@mcp.tool()
def calcular_hash_texto(texto: str, algoritmo: str = "sha256") -> str:
    """Calcula el hash de un texto arbitrario.

    Útil para verificar integridad de datos, comparar valores o crear identificadores.

    Args:
        texto: el texto a hashear
        algoritmo: sha256, sha512, sha1, md5, blake2b, sha3_256
    """
    return crypto.calcular_hash_texto(texto, algoritmo)


@mcp.tool()
def analizar_jwt(token: str) -> str:
    """Decodifica y analiza un JWT (JSON Web Token) sin verificar la firma.

    Muestra header, payload y todos los claims. Detecta: tokens expirados,
    algoritmo 'none' (vulnerabilidad crítica), algoritmos simétricos vs asimétricos,
    claims de seguridad (sub, iss, aud, roles, scope, permissions).

    Args:
        token: JWT en formato header.payload.signature
    """
    return crypto.analizar_jwt(token)


@mcp.tool()
def codificar_base64(texto: str, url_safe: bool = False) -> str:
    """Codifica un texto en Base64 (standard o URL-safe).

    Args:
        texto: texto a codificar
        url_safe: usar variante URL-safe (reemplaza +/ por -_, sin padding)
    """
    return crypto.codificar_base64(texto, url_safe)


@mcp.tool()
def decodificar_base64(texto: str) -> str:
    """Decodifica texto en Base64 (soporta standard, URL-safe, con o sin padding).

    Args:
        texto: texto en Base64 a decodificar
    """
    return crypto.decodificar_base64(texto)


@mcp.tool()
def generar_token_aleatorio(longitud: int = 32, formato: str = "hex") -> str:
    """Genera un token criptográficamente seguro para API keys, secrets, session IDs, etc.

    Args:
        longitud: longitud en bytes de entropía (16-256, default: 32)
        formato: 'hex' (64 chars para 32 bytes), 'base64', o 'urlsafe'
    """
    return crypto.generar_token_aleatorio(longitud, formato)


# --- Entrypoint ----------------------------------------------------------------

def main() -> None:
    """Arranca el servidor MCP usando stdio."""
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
