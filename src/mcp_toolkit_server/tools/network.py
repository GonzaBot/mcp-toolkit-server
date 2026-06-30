"""Herramientas de red, reconocimiento web y análisis de infraestructura."""

import json
import socket
import ssl
import urllib.error
import urllib.request
from datetime import datetime, timezone


def verificar_certificado_ssl(dominio: str, puerto: int = 443) -> str:
    """Inspecciona el certificado SSL/TLS de un dominio: validez, expiración, emisor y SANs.

    Args:
        dominio: hostname a inspeccionar (ej: "google.com")
        puerto: puerto HTTPS (por defecto 443)
    """
    dominio = dominio.replace("https://", "").replace("http://", "").split("/")[0]

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((dominio, puerto), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=dominio) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                version = ssock.version()
    except ssl.SSLCertVerificationError as e:
        return f"CERTIFICADO INVÁLIDO — {dominio}\nError: {e}"
    except ssl.SSLError as e:
        return f"Error SSL — {dominio}\n{e}"
    except (socket.gaierror, OSError) as e:
        return f"Error de conexión — {dominio}\n{e}"

    not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    not_before = datetime.strptime(cert["notBefore"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    dias_restantes = (not_after - now).days

    subject = dict(x[0] for x in cert.get("subject", []))
    issuer = dict(x[0] for x in cert.get("issuer", []))
    sans = [v for t, v in cert.get("subjectAltName", []) if t == "DNS"]

    if dias_restantes < 0:
        estado = "EXPIRADO"
    elif dias_restantes <= 14:
        estado = f"CRÍTICO — expira en {dias_restantes} días"
    elif dias_restantes <= 30:
        estado = f"ADVERTENCIA — expira en {dias_restantes} días"
    else:
        estado = f"VÁLIDO ({dias_restantes} días restantes)"

    lineas = [
        f"Certificado SSL — {dominio}:{puerto}",
        f"Estado:       {estado}",
        f"Protocolo:    {version}",
        f"Cifrado:      {cipher[0] if cipher else 'N/A'}",
        f"Sujeto CN:    {subject.get('commonName', 'N/A')}",
        f"Organización: {subject.get('organizationName', 'N/A')}",
        f"Emisor:       {issuer.get('organizationName', 'N/A')}",
        f"Válido desde: {not_before.strftime('%Y-%m-%d')}",
        f"Expira:       {not_after.strftime('%Y-%m-%d')}",
        f"SANs ({len(sans)}): {', '.join(sans[:8])}{'...' if len(sans) > 8 else ''}",
    ]
    return "\n".join(lineas)


def verificar_headers_seguridad(url: str) -> str:
    """Audita los HTTP security headers de una URL.

    Verifica: HSTS, CSP, X-Frame-Options, X-Content-Type-Options,
    Referrer-Policy, Permissions-Policy. Detecta fugas de información
    en Server / X-Powered-By.

    Args:
        url: URL a auditar (ej: "https://miapp.com" o "miapp.com")
    """
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    try:
        req = urllib.request.Request(
            url, headers={"User-Agent": "MCP-Toolkit-SecurityAudit/1.0"}
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            status = resp.status
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as e:
        status = e.code
        hdrs = {k.lower(): v for k, v in e.headers.items()}
    except urllib.error.URLError as e:
        return f"Error al conectar con {url}: {e}"

    checks = [
        ("strict-transport-security", "HSTS"),
        ("content-security-policy", "CSP"),
        ("x-frame-options", "Clickjacking Protection"),
        ("x-content-type-options", "MIME Sniffing Protection"),
        ("referrer-policy", "Referrer Policy"),
        ("permissions-policy", "Permissions Policy"),
    ]

    presentes, ausentes = [], []
    for header, nombre in checks:
        valor = hdrs.get(header)
        if valor:
            presentes.append(f"  [OK] {header}: {valor[:90]}")
        else:
            ausentes.append(f"  [--] {header}  ({nombre})")

    score = len(presentes)
    nivel = ["Crítico", "Muy bajo", "Bajo", "Medio", "Bueno", "Muy bueno", "Excelente"][score]

    resultado = [
        f"Auditoría de headers — {url}",
        f"HTTP Status: {status}",
        f"Score: {score}/6 — {nivel}",
    ]

    if presentes:
        resultado += ["", "Headers presentes:"] + presentes
    if ausentes:
        resultado += ["", "Headers ausentes:"] + ausentes

    # Fugas de información
    fugas = []
    for leak_header in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
        val = hdrs.get(leak_header)
        if val:
            fugas.append(f"  {leak_header}: {val}")

    if fugas:
        resultado += ["", "Fuga de información (tecnología expuesta):"] + fugas

    return "\n".join(resultado)


def hacer_request_http(
    url: str,
    metodo: str = "GET",
    headers_json: str = "{}",
    body: str = "",
    timeout: int = 10,
) -> str:
    """Realiza una petición HTTP completa y devuelve status, headers y body.

    Útil para probar APIs, analizar respuestas, debugging de endpoints.

    Args:
        url: URL de destino
        metodo: método HTTP (GET, POST, PUT, DELETE, HEAD, PATCH, OPTIONS)
        headers_json: headers adicionales como JSON string (ej: '{"Authorization":"Bearer tok"}')
        body: cuerpo de la petición (para POST/PUT/PATCH)
        timeout: tiempo de espera en segundos (1-60)
    """
    metodo = metodo.upper()
    timeout = max(1, min(60, timeout))

    hdrs = {"User-Agent": "MCP-Toolkit/1.0"}
    if headers_json and headers_json != "{}":
        try:
            hdrs.update(json.loads(headers_json))
        except json.JSONDecodeError as e:
            return f"Error: headers_json no es un JSON válido. {e}"

    data = body.encode("utf-8") if body else None
    if data and "content-type" not in {k.lower() for k in hdrs}:
        hdrs["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data, headers=hdrs, method=metodo)

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = resp.status
            resp_hdrs = dict(resp.headers)
            body_bytes = resp.read(65536)
    except urllib.error.HTTPError as e:
        status = e.code
        resp_hdrs = dict(e.headers)
        try:
            body_bytes = e.read(65536)
        except Exception:
            body_bytes = b""
    except urllib.error.URLError as e:
        return f"Error de conexión: {e}"

    try:
        body_text = body_bytes.decode("utf-8")
    except UnicodeDecodeError:
        body_text = f"[Respuesta binaria — {len(body_bytes)} bytes]"

    lineas = [
        f"{metodo} {url}",
        f"Status: {status}",
        "",
        "--- Response Headers ---",
    ]
    for k, v in list(resp_hdrs.items())[:20]:
        lineas.append(f"  {k}: {v}")

    lineas += ["", f"--- Body ({len(body_bytes)} bytes) ---"]

    if len(body_text) > 3000:
        lineas.append(body_text[:3000])
        lineas.append(f"\n[... {len(body_text) - 3000} caracteres truncados]")
    else:
        lineas.append(body_text)

    return "\n".join(lineas)


def consultar_dns(dominio: str, tipo: str = "A") -> str:
    """Realiza consultas DNS para un dominio: A, AAAA, MX, NS, TXT, CNAME.

    Args:
        dominio: dominio a consultar (ej: "google.com")
        tipo: tipo de registro DNS — A, AAAA, MX, NS, TXT, CNAME
    """
    tipo = tipo.upper()
    dominio = dominio.replace("https://", "").replace("http://", "").split("/")[0]

    try:
        import dns.resolver  # type: ignore
        try:
            respuestas = dns.resolver.resolve(dominio, tipo)
            resultados = [str(r) for r in respuestas]
            return f"DNS {tipo} — {dominio}\n" + "\n".join(f"  {r}" for r in resultados)
        except dns.resolver.NXDOMAIN:
            return f"Error: el dominio '{dominio}' no existe (NXDOMAIN)."
        except dns.resolver.NoAnswer:
            return f"No hay registros {tipo} para '{dominio}'."
        except dns.resolver.NoNameservers:
            return f"Error: sin nameservers disponibles para '{dominio}'."
        except Exception as e:
            return f"Error en consulta DNS: {e}"

    except ImportError:
        # Fallback con stdlib solo para A y AAAA
        if tipo == "A":
            try:
                resultados = list({r[4][0] for r in socket.getaddrinfo(dominio, None, socket.AF_INET)})
                return f"DNS A — {dominio}\n" + "\n".join(f"  {ip}" for ip in resultados)
            except socket.gaierror as e:
                return f"Error resolviendo {dominio}: {e}"
        elif tipo == "AAAA":
            try:
                resultados = list({r[4][0] for r in socket.getaddrinfo(dominio, None, socket.AF_INET6)})
                return f"DNS AAAA — {dominio}\n" + "\n".join(f"  {ip}" for ip in resultados)
            except socket.gaierror as e:
                return f"Error resolviendo {dominio}: {e}"
        else:
            return (
                f"Para registros {tipo} instalá dnspython:\n"
                "  pip install dnspython\n"
                "Los registros A/AAAA funcionan sin dependencias adicionales."
            )


def whois_dominio(dominio: str) -> str:
    """Consulta información WHOIS de un dominio: registrante, fechas, nameservers.

    Args:
        dominio: dominio a consultar (ej: "google.com", "openai.com")
    """
    for prefix in ("https://", "http://", "www."):
        if dominio.startswith(prefix):
            dominio = dominio[len(prefix):]
    dominio = dominio.split("/")[0].strip()

    tld = dominio.rsplit(".", 1)[-1].lower()

    whois_servers = {
        "com": "whois.verisign-grs.com",
        "net": "whois.verisign-grs.com",
        "org": "whois.pir.org",
        "io":  "whois.nic.io",
        "co":  "whois.nic.co",
        "ar":  "whois.nic.ar",
        "es":  "whois.nic.es",
        "uk":  "whois.nic.uk",
        "de":  "whois.denic.de",
        "fr":  "whois.nic.fr",
        "us":  "whois.nic.us",
        "dev": "whois.nic.google",
        "app": "whois.nic.google",
        "ai":  "whois.nic.ai",
    }
    server = whois_servers.get(tld, f"whois.nic.{tld}")

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(10)
            s.connect((server, 43))
            s.sendall(f"{dominio}\r\n".encode())
            chunks = []
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
        raw = b"".join(chunks).decode("utf-8", errors="replace")
    except socket.gaierror:
        return f"Error: no se pudo conectar al servidor WHOIS ({server})."
    except OSError as e:
        return f"Error de red en WHOIS: {e}"

    interesting = [
        "domain name", "registrar", "updated date", "creation date",
        "registry expiry date", "registrant", "name server", "dnssec",
        "status", "registrar url", "registrar iana id",
        "created", "expires", "changed", "nserver",
    ]

    lines = []
    for line in raw.split("\n"):
        line = line.strip()
        if not line or line.startswith(("%", "#", ">>>")):
            continue
        if ":" in line:
            key = line.split(":")[0].lower()
            if any(k in key for k in interesting):
                lines.append(line)

    if not lines:
        return f"WHOIS — {dominio}\nNo se extrajo información del servidor {server}.\nRespuesta cruda:\n{raw[:800]}"

    return f"WHOIS — {dominio} (via {server})\n" + "\n".join(lines[:35])
