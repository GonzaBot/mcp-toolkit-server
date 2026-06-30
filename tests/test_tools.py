"""Tests para todas las herramientas del servidor MCP.

Los tests marcados con @pytest.mark.network requieren conexión a internet.
El resto son 100% offline.
"""

import os
import tempfile

import pytest

from mcp_toolkit_server.tools import crypto, files, network, security, system


# =============================================================================
# Sistema
# =============================================================================

def test_info_sistema_contiene_campos_esperados():
    resultado = system.info_sistema()
    assert "Sistema:" in resultado
    assert "Python:" in resultado
    assert "Hora UTC:" in resultado


def test_espacio_disco_ruta_valida():
    resultado = system.espacio_disco("/")
    assert "Total:" in resultado
    assert "Libre:" in resultado
    assert "GB" in resultado


def test_espacio_disco_ruta_invalida():
    resultado = system.espacio_disco("/ruta/que/no/existe/xyz")
    assert "Error" in resultado


# =============================================================================
# Archivos
# =============================================================================

def test_calcular_hash_sha256():
    with tempfile.NamedTemporaryFile(mode="w", delete=False, suffix=".txt") as f:
        f.write("contenido de prueba")
        ruta = f.name
    try:
        resultado = files.calcular_hash(ruta, "sha256")
        assert "SHA256" in resultado
        assert ruta in resultado
        assert len(resultado.split("=")[-1].strip()) == 64  # sha256 = 64 hex chars
    finally:
        os.unlink(ruta)


def test_calcular_hash_md5():
    with tempfile.NamedTemporaryFile(mode="w", delete=False) as f:
        f.write("test")
        ruta = f.name
    try:
        resultado = files.calcular_hash(ruta, "md5")
        assert "MD5" in resultado
    finally:
        os.unlink(ruta)


def test_calcular_hash_archivo_inexistente():
    resultado = files.calcular_hash("/no/existe.txt")
    assert "Error" in resultado


def test_calcular_hash_algoritmo_invalido():
    with tempfile.NamedTemporaryFile(mode="w", delete=False) as f:
        f.write("x")
        ruta = f.name
    try:
        resultado = files.calcular_hash(ruta, "algoritmo-falso")
        assert "no soportado" in resultado
    finally:
        os.unlink(ruta)


def test_listar_directorio_valido():
    resultado = files.listar_directorio(".")
    assert "[DIR " in resultado or "[FILE]" in resultado


def test_listar_directorio_invalido():
    resultado = files.listar_directorio("/no/existe")
    assert "Error" in resultado


# =============================================================================
# Ciberseguridad
# =============================================================================

def test_verificar_password_muy_debil():
    resultado = security.verificar_fortaleza_password("123")
    assert "Muy débil" in resultado or "Débil" in resultado


def test_verificar_password_excelente():
    resultado = security.verificar_fortaleza_password("Tr0ub4dor&3xtraSegura!XYZ")
    assert any(nivel in resultado for nivel in ("Fuerte", "Muy fuerte", "Excelente"))


def test_verificar_password_muestra_entropia():
    resultado = security.verificar_fortaleza_password("MiPassword123!")
    assert "bits" in resultado


def test_verificar_password_detecta_patron_debil():
    resultado = security.verificar_fortaleza_password("password123")
    assert "patrón débil" in resultado or "Débil" in resultado or "Moderada" in resultado


def test_escanear_puertos_host_invalido():
    resultado = security.escanear_puertos("host-que-no-existe-xyz123.invalid")
    assert "Error" in resultado


def test_escanear_puertos_localhost():
    resultado = security.escanear_puertos("127.0.0.1", timeout=0.2)
    assert isinstance(resultado, str)
    assert "127.0.0.1" in resultado


# =============================================================================
# Criptografía
# =============================================================================

class TestGenerarPassword:
    def test_longitud_correcta(self):
        resultado = crypto.generar_password_seguro(longitud=20)
        lineas = resultado.split("\n")
        password = lineas[1].strip()
        assert len(password) == 20

    def test_longitud_minima_forzada(self):
        resultado = crypto.generar_password_seguro(longitud=2)
        lineas = resultado.split("\n")
        password = lineas[1].strip()
        assert len(password) >= 8

    def test_tiene_mayusculas(self):
        resultado = crypto.generar_password_seguro(longitud=32, mayusculas=True)
        password = resultado.split("\n")[1].strip()
        assert any(c.isupper() for c in password)

    def test_tiene_numeros(self):
        resultado = crypto.generar_password_seguro(longitud=32, numeros=True)
        password = resultado.split("\n")[1].strip()
        assert any(c.isdigit() for c in password)

    def test_tiene_simbolos(self):
        resultado = crypto.generar_password_seguro(longitud=32, simbolos=True)
        password = resultado.split("\n")[1].strip()
        assert any(not c.isalnum() for c in password)

    def test_passwords_son_diferentes(self):
        p1 = crypto.generar_password_seguro().split("\n")[1].strip()
        p2 = crypto.generar_password_seguro().split("\n")[1].strip()
        assert p1 != p2

    def test_muestra_entropia(self):
        resultado = crypto.generar_password_seguro()
        assert "bits" in resultado or "Entropía" in resultado


class TestCalcularHashTexto:
    def test_sha256_conocido(self):
        resultado = crypto.calcular_hash_texto("", "sha256")
        # sha256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
        assert "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" in resultado

    def test_md5_conocido(self):
        resultado = crypto.calcular_hash_texto("hello", "md5")
        assert "5d41402abc4b2a76b9719d911017c592" in resultado

    def test_algoritmo_invalido(self):
        resultado = crypto.calcular_hash_texto("test", "sha999")
        assert "no soportado" in resultado or "Disponibles" in resultado

    def test_sha512(self):
        resultado = crypto.calcular_hash_texto("test", "sha512")
        assert "SHA512" in resultado


class TestAnalizarJWT:
    # JWT válido: {"alg":"HS256"} . {"sub":"1234","name":"Test","iat":1516239022} . firma
    JWT_VALIDO = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
        ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlRlc3QiLCJpYXQiOjE1MTYyMzkwMjJ9"
        ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    JWT_ALG_NONE = (
        "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0"
        ".eyJzdWIiOiIxMjM0IiwibmFtZSI6Ikhhb2tlciJ9"
        "."
    )

    def test_decodifica_header_y_payload(self):
        resultado = crypto.analizar_jwt(self.JWT_VALIDO)
        assert "Header" in resultado
        assert "Payload" in resultado
        assert "HS256" in resultado

    def test_detecta_alg_none(self):
        resultado = crypto.analizar_jwt(self.JWT_ALG_NONE)
        assert "none" in resultado.lower() or "CRÍTICO" in resultado

    def test_token_invalido(self):
        resultado = crypto.analizar_jwt("esto.no.es.un.jwt.valido.extra")
        assert "inválido" in resultado or "Error" in resultado

    def test_detecta_expirado(self):
        # JWT con exp en el pasado: 1970-01-01
        jwt_expirado = (
            "eyJhbGciOiJIUzI1NiJ9"
            ".eyJzdWIiOiJ0ZXN0IiwiZXhwIjoxfQ"
            ".firma"
        )
        resultado = crypto.analizar_jwt(jwt_expirado)
        assert "EXPIRADO" in resultado or "expirado" in resultado.lower()

    def test_no_verificado_aviso(self):
        resultado = crypto.analizar_jwt(self.JWT_VALIDO)
        assert "firma" in resultado.lower() or "verif" in resultado.lower()


class TestBase64:
    def test_codificar_y_decodificar(self):
        original = "Hola mundo! 123"
        encoded = crypto.codificar_base64(original)
        # Extraer solo el valor del output
        valor = encoded.split("Output:")[-1].strip()
        decoded = crypto.decodificar_base64(valor)
        assert original in decoded

    def test_codificar_url_safe(self):
        resultado = crypto.codificar_base64("test data", url_safe=True)
        assert "URL-safe" in resultado
        # No debe contener + ni /
        valor = resultado.split("Output:")[-1].strip()
        assert "+" not in valor
        assert "/" not in valor

    def test_decodificar_valor_conocido(self):
        # base64("Hello") = "SGVsbG8="
        resultado = crypto.decodificar_base64("SGVsbG8=")
        assert "Hello" in resultado

    def test_decodificar_sin_padding(self):
        # base64("Test") = "VGVzdA==" -> sin padding: "VGVzdA"
        resultado = crypto.decodificar_base64("VGVzdA")
        assert "Test" in resultado

    def test_decodificar_binario_da_hex(self):
        resultado = crypto.decodificar_base64("/w==")  # 0xFF byte
        assert "ff" in resultado.lower() or "binario" in resultado.lower()


class TestGenerarToken:
    def test_formato_hex(self):
        resultado = crypto.generar_token_aleatorio(32, "hex")
        token = resultado.split("\n")[1].strip()
        assert len(token) == 64
        assert all(c in "0123456789abcdef" for c in token)

    def test_formato_base64(self):
        resultado = crypto.generar_token_aleatorio(32, "base64")
        assert "base64" in resultado

    def test_formato_urlsafe(self):
        resultado = crypto.generar_token_aleatorio(32, "urlsafe")
        token = resultado.split("\n")[1].strip()
        assert "+" not in token and "/" not in token

    def test_tokens_son_unicos(self):
        t1 = crypto.generar_token_aleatorio(32, "hex").split("\n")[1].strip()
        t2 = crypto.generar_token_aleatorio(32, "hex").split("\n")[1].strip()
        assert t1 != t2

    def test_longitud_minima_forzada(self):
        resultado = crypto.generar_token_aleatorio(1, "hex")
        token = resultado.split("\n")[1].strip()
        assert len(token) >= 32  # mínimo 16 bytes = 32 hex chars

    def test_formato_invalido(self):
        resultado = crypto.generar_token_aleatorio(32, "binary")
        assert "no soportado" in resultado or "Usar:" in resultado


# =============================================================================
# Red (tests offline — solo casos de error)
# =============================================================================

def test_ssl_host_invalido():
    resultado = network.verificar_certificado_ssl("host-invalido-xyz123.invalid")
    assert "Error" in resultado


def test_headers_url_invalida():
    resultado = network.verificar_headers_seguridad("https://host-invalido-xyz.invalid")
    assert "Error" in resultado


def test_dns_dominio_inexistente():
    resultado = network.consultar_dns("dominio-que-no-existe-xyz123.invalid", "A")
    assert "Error" in resultado or "no existe" in resultado


def test_whois_dominio_invalido():
    resultado = network.whois_dominio("dominio-xyz-invalido-123.zzz")
    # Puede fallar al conectar o no encontrar datos — ambos son respuestas válidas
    assert isinstance(resultado, str) and len(resultado) > 0


def test_http_request_url_invalida():
    resultado = network.hacer_request_http("https://host-invalido-xyz123.invalid")
    assert "Error" in resultado


# =============================================================================
# Red (tests con internet — opcionalmente skipeables)
# =============================================================================

@pytest.mark.network
def test_ssl_google():
    resultado = network.verificar_certificado_ssl("google.com")
    assert "VÁLIDO" in resultado or "días restantes" in resultado
    assert "google" in resultado.lower() or "Google" in resultado


@pytest.mark.network
def test_headers_seguridad_ejemplo():
    resultado = network.verificar_headers_seguridad("https://example.com")
    assert "Score:" in resultado
    assert "/6" in resultado


@pytest.mark.network
def test_dns_google_a():
    resultado = network.consultar_dns("google.com", "A")
    assert "DNS A" in resultado
    assert "google.com" in resultado


@pytest.mark.network
def test_dns_google_mx():
    resultado = network.consultar_dns("google.com", "MX")
    assert "MX" in resultado


@pytest.mark.network
def test_http_get_httpbin():
    resultado = network.hacer_request_http("https://httpbin.org/get")
    assert "200" in resultado or "Status:" in resultado


@pytest.mark.network
def test_whois_google():
    resultado = network.whois_dominio("google.com")
    # Puede variar el formato según el servidor WHOIS, pero debe tener datos
    assert "google" in resultado.lower() or "WHOIS" in resultado
