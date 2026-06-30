# Lab — Hands-on con MCP Toolkit Server

Guía práctica para aprender a usar cada herramienta del servidor desde el MCP Inspector.  
Sin Claude, sin configuración extra. Solo vos, el inspector y resultados reales.

---

## Antes de empezar

Arrancá el inspector en una terminal y dejalo corriendo:

```bash
npx @modelcontextprotocol/inspector mcp-toolkit-server
```

Abrí el browser en **http://localhost:5173**  
En el panel izquierdo vas a ver la lista de herramientas. Hacé click en una, completá los parámetros y presioná **Run**.

---

## Lab 1 — Sistema

### 1.1 `info_sistema`
Sin parámetros. Hacé click en **Run**.

**¿Qué aprendés?** Qué información básica del host está disponible para un atacante si comprometiera este servidor.

---

### 1.2 `espacio_disco`
| Parámetro | Valor |
|---|---|
| `ruta` | `/` |

Probá también con `/home` y `/tmp`.

**¿Qué aprendés?** Un servidor con poco espacio libre puede ser vulnerable a ataques de denegación de servicio por llenado de disco (log flooding).

---

## Lab 2 — Integridad de archivos

### 2.1 `calcular_hash`

Primero creá un archivo de prueba en la terminal:

```bash
echo "datos importantes" > /tmp/archivo_prueba.txt
```

Luego en el inspector:
| Parámetro | Valor |
|---|---|
| `ruta_archivo` | `/tmp/archivo_prueba.txt` |
| `algoritmo` | `sha256` |

Guardá el hash que te devuelve. Ahora modificá el archivo:

```bash
echo "datos modificados" > /tmp/archivo_prueba.txt
```

Volvé a calcular el hash. Es completamente diferente.

**¿Qué aprendés?** Así funcionan las sumas de verificación que publican los vendors de software. Si descargás un binario y el hash no coincide con el oficial → el archivo fue alterado.

---

## Lab 3 — Certificados SSL

### 3.1 `verificar_certificado_ssl`

Probá con estos dominios uno por uno y compará los resultados:

| `dominio` | Qué vas a ver |
|---|---|
| `google.com` | CA grande (Google Trust Services), muchos SANs |
| `expired.badssl.com` | Certificado expirado — estado EXPIRADO |
| `self-signed.badssl.com` | Certificado autofirmado — error de verificación |
| `wrong.host.badssl.com` | CN no coincide con el dominio |
| `localhost` | Error de conexión (no hay servidor) |

> **badssl.com** es un sitio creado específicamente para practicar este tipo de análisis.

**¿Qué aprendés?**
- Diferencia entre CA pública, autofirmada y expirada
- Qué son los SANs (Subject Alternative Names) y por qué importan
- Por qué `self-signed` dispara alertas en browsers y clientes HTTP
- Cómo un atacante podría interceptar tráfico con un cert inválido (MITM)

---

## Lab 4 — Auditoría de Headers HTTP

### 4.1 `verificar_headers_seguridad`

Probá estos sitios y anotá el score de cada uno:

| `url` | Score esperado |
|---|---|
| `https://google.com` | Alto |
| `https://github.com` | Alto |
| `https://example.com` | Bajo |
| `http://neverssl.com` | Muy bajo (HTTP puro) |
| `https://tuproyecto.com` | ¿? — auditá el tuyo |

**Headers que vas a encontrar (o no):**

| Header | Qué protege |
|---|---|
| `Strict-Transport-Security` | Fuerza HTTPS, evita downgrade a HTTP |
| `Content-Security-Policy` | Previene XSS definiendo qué recursos puede cargar la página |
| `X-Frame-Options` | Evita que la página sea embebida en un iframe (clickjacking) |
| `X-Content-Type-Options` | Evita que el browser "adivine" el tipo de archivo (MIME sniffing) |
| `Referrer-Policy` | Controla qué URL se manda como Referrer |
| `Permissions-Policy` | Restringe acceso a cámara, micrófono, geolocalización |

**¿Qué aprendés?** Cómo auditar la superficie de ataque de una aplicación web sin tocar el código, solo analizando las respuestas HTTP.

---

## Lab 5 — Peticiones HTTP

### 5.1 `hacer_request_http` — GET básico

| Parámetro | Valor |
|---|---|
| `url` | `https://httpbin.org/get` |
| `metodo` | `GET` |

httpbin es un servicio que devuelve exactamente lo que recibió. Vas a ver tus propios headers en la respuesta.

---

### 5.2 POST con body

| Parámetro | Valor |
|---|---|
| `url` | `https://httpbin.org/post` |
| `metodo` | `POST` |
| `body` | `{"usuario": "test", "accion": "login"}` |

---

### 5.3 Con header de autenticación

| Parámetro | Valor |
|---|---|
| `url` | `https://httpbin.org/bearer` |
| `metodo` | `GET` |
| `headers_json` | `{"Authorization": "Bearer mitoken123"}` |

**¿Qué aprendés?** A hacer el equivalente de Postman/curl directamente desde el servidor MCP. Útil para probar endpoints de APIs durante un pentest o desarrollo.

---

## Lab 6 — Reconocimiento DNS

### 6.1 `consultar_dns` — Tipos de registros

Usá `google.com` como dominio y probá estos tipos:

| `tipo` | Qué devuelve |
|---|---|
| `A` | Direcciones IPv4 del servidor |
| `AAAA` | Direcciones IPv6 |
| `MX` | Servidores de mail — útil para saber qué proveedor de email usan |
| `NS` | Nameservers — quién gestiona el DNS |
| `TXT` | Registros de texto: SPF, DKIM, verificaciones de dominio |

**Ejercicio:** buscá los registros TXT de `google.com`. Vas a ver el registro SPF que define qué servidores tienen autorización para enviar email en nombre de Google. Esto se usa para detectar spoofing.

**¿Qué aprendés?** Reconocimiento pasivo de infraestructura — sin tocar el objetivo más que con consultas DNS públicas.

---

## Lab 7 — WHOIS

### 7.1 `whois_dominio`

| `dominio` | Qué vas a ver |
|---|---|
| `google.com` | Registrado en 1997, registrador MarkMonitor |
| `github.com` | Adquirido por Microsoft |
| `openai.com` | Fecha de creación vs cuándo se hizo conocida la empresa |

**Cosas a buscar en el output:**
- **Creation Date** — antigüedad del dominio (dominio nuevo = señal de phishing)
- **Registry Expiry Date** — si vence pronto puede ser que abandonen el dominio
- **Registrar** — quién lo registró y en qué país
- **Name Server** — infraestructura DNS usada

**¿Qué aprendés?** WHOIS es uno de los primeros pasos en reconocimiento OSINT. Un dominio creado hace 3 días que imita a un banco es claramente phishing.

---

## Lab 8 — Escaneo de puertos

> ⚠️ Solo sobre tu propia máquina o redes donde tengas autorización.

### 8.1 `escanear_puertos` — localhost

| Parámetro | Valor |
|---|---|
| `host` | `127.0.0.1` |
| `timeout` | `0.3` |

Los puertos abiertos que veas son servicios corriendo en tu máquina ahora mismo.

**Ejercicio:** abrí otro terminal, levantá un servidor HTTP simple:

```bash
python3 -m http.server 8080
```

Volvé al inspector y escaneá `127.0.0.1` de nuevo. El puerto 8080 ahora aparece abierto. Cerralo con Ctrl+C y volvé a escanear — desaparece.

**¿Qué aprendés?** Cómo un atacante ve la superficie expuesta de un servidor. Los puertos marcados como CRÍTICO (Redis, Docker, MongoDB sin auth) son los primeros que se buscan en un ataque real.

---

## Lab 9 — Contraseñas y entropía

### 9.1 `verificar_fortaleza_password`

Probá estas contraseñas en orden y fijate cómo sube la entropía:

| Contraseña | Entropía esperada |
|---|---|
| `123456` | ~20 bits — Muy débil |
| `password` | ~40 bits — Débil + patrón detectado |
| `MiCasa123` | ~55 bits — Moderada |
| `M1C@s4#2024!` | ~75 bits — Fuerte |
| `xK9#mP2$nL7@qR4!` | ~100 bits — Excelente |

**¿Qué aprendés?** La entropía mide cuánto trabajo le cuesta a un atacante adivinar la contraseña por fuerza bruta. Cada bit extra duplica el tiempo de crackeo. 128 bits es prácticamente irrompible con hardware actual.

---

### 9.2 `generar_password_seguro`

Generá contraseñas con distintas configuraciones:

| `longitud` | `simbolos` | Uso recomendado |
|---|---|---|
| `16` | `true` | Cuenta online |
| `32` | `true` | Clave de cifrado, master password |
| `12` | `false` | Cuando el sistema no acepta símbolos |

Copiá la contraseña generada y pegala en `verificar_fortaleza_password` para ver su análisis.

---

## Lab 10 — Criptografía y tokens

### 10.1 `calcular_hash_texto`

El SHA-256 del string vacío es siempre el mismo valor conocido:

| `texto` | `algoritmo` | Hash esperado |
|---|---|---|
| `` (vacío) | `sha256` | `e3b0c44...` |
| `hello` | `md5` | `5d41402...` |
| `admin` | `sha256` | `8c6976e5...` |

**Ejercicio:** buscá en internet "sha256 common passwords list". Los atacantes tienen tablas (rainbow tables) con los hashes de millones de contraseñas comunes. Por eso nunca se deben guardar contraseñas como hashes simples — se necesita salt.

---

### 10.2 `analizar_jwt`

Pegá este JWT real de ejemplo en el inspector:

```
eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwicm9sZSI6ImFkbWluIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c
```

Fijate que en el payload dice `"role": "admin"`. Esto ilustra un problema real: si el servidor no verifica la firma correctamente, un atacante podría modificar ese campo.

**JWT con algoritmo `none` (vulnerabilidad crítica):**

```
eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjM0IiwicGF0aCI6ImFkbWluIiwicm9sZSI6ImFkbWluIn0.
```

El analyzer debería marcar esto como CRÍTICO.

**¿Qué aprendés?** JWTs se usan en casi toda API moderna. Saber leerlos y detectar vulnerabilidades como `alg:none`, tokens expirados o claims sensibles es una habilidad core en seguridad web.

---

### 10.3 `codificar_base64` / `decodificar_base64`

Base64 no es cifrado — es solo codificación. Cualquiera puede decodificarlo.

**Ejercicio:**
1. Codificá el texto `usuario:contraseña` en base64
2. El resultado va a ser algo como `dXN1YXJpbzpjb250cmFzZcOxYQ==`
3. Decodificalo para comprobarlo

Esto es exactamente cómo funciona **HTTP Basic Authentication** — esa "autenticación" que ves en algunas APIs. La "credencial" es solo base64, no está cifrada. Por eso Basic Auth sin HTTPS es una vulnerabilidad grave.

---

### 10.4 `generar_token_aleatorio`

Generá tokens para distintos usos:

| `longitud` | `formato` | Uso |
|---|---|---|
| `32` | `hex` | API key (64 chars) |
| `32` | `urlsafe` | Session ID, JWT secret |
| `64` | `hex` | Signing key |

**¿Qué aprendés?** La diferencia entre `secrets.token_bytes()` (criptográficamente seguro) y `random.random()` (predecible). Los tokens de reset de contraseña o session IDs generados con `random` son vulnerables a ataques de predicción.

---

## Ruta de estudio sugerida

```
Semana 1  → Labs 3, 4          (SSL y headers — web security basics)
Semana 2  → Labs 6, 7          (DNS y WHOIS — reconocimiento OSINT)
Semana 3  → Lab 8              (puertos — network security)
Semana 4  → Labs 9, 10         (cripto — fundamentos de criptografía aplicada)
Semana 5  → Lab 5 + tu propia app (auditar algo real)
```

---

## Recursos para profundizar

- [HackTricks](https://book.hacktricks.xyz/) — técnicas detalladas de cada vector
- [PortSwigger Web Academy](https://portswigger.net/web-security) — labs gratuitos de web security
- [badssl.com](https://badssl.com) — todos los casos de error SSL para practicar
- [jwt.io](https://jwt.io) — debugger visual de JWTs
- [dnsdumpster.com](https://dnsdumpster.com) — reconocimiento DNS visual
