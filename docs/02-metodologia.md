# 02 · Metodología: qué hace durante un escaneo

Cada sonda se documenta con el mismo formato del informe de laboratorio:
**¿Qué hace? · ¿Por qué? · ¿Con qué? · ¿Qué NO hace?**

## Cómo se decide el conjunto de puertos

1. El **perfil** fija la base: `fast` = 20 puertos comunes, `lab` = ~115 puertos
   curados (incluye los clásicos de Metasploitable 2: 512, 513, 514, 1524, 2121,
   3632, 6000, 6667...), `full` = 1-65535.
2. Se **intersecta** con `allowed_ports` del ROE (si el ROE acota puertos).
3. `--ports "80,443,8080"` en el CLI sobreescribe la base — pero **nunca** salta
   la intersección con el ROE.

Los CIDR/rangos se expanden con un límite consciente (`--max-hosts`, 256 por
defecto) que exige ampliarlo a propósito si el alcance es mayor.

## Fase 1 · Descubrimiento

### `tcp_ping_sweep`
- **Qué hace:** intenta una conexión TCP por host a los puertos de sondeo
  (PING_PORTS ∩ alcance + los puertos explícitos de los targets URL).
- **Por qué:** muchas redes de lab filtran ICMP pero no TCP; y un **rechazo**
  (RST) también demuestra que el host está vivo — un host "callado" en un puerto
  sin servicio responde RST al instante.
- **Con qué:** `asyncio.open_connection` con timeout de 1,5 s por intento,
  concurrencia limitada por semáforo y ritmo por lotes según `max_rate_pps` del
  ROE. Un host queda **alive** si hubo `open` o `refused`; si todo fue timeout,
  queda **unknown** (no "apagado").
- **Qué no hace:** no envía SYN crudos ni ARP (requieren privilegios/librerías
  extra; se degradan por diseño).

### `icmp_ping`
- **Qué hace:** un echo ICMP por host usando el binario `ping` del sistema.
- **Por qué:** es la prueba de vida más barata y no abre conexiones.
- **Con qué:** `subprocess` con flags por plataforma (`-n 1 -w 1500` en Windows,
  `-c 1 -W 2` en Linux) y parseo de la respuesta (`TTL=`, `1 received`).
- **Qué no hace:** no escanea puertos. Si el binario no existe o el sistema lo
  impide, se omite y queda documentado — no se simula un resultado.

## Fase 2 · Puertos

### `tcp_connect_scan` (por defecto)
- **Qué hace:** escaneo TCP connect completo del conjunto de puertos por host
  vivo; los hosts **unknown** (sin respuesta) reciben solo el conjunto reducido
  de sondeo para no penalizar barridos grandes.
- **Por qué:** el connect scan funciona sin privilegios en cualquier OS (a
  diferencia del SYN scan) y la clasificación triple es la honesta:
  `open` / `closed` (rechazo) / `filtered` (timeout — no prueba firewall).
- **Con qué:** asyncio con semáforo de concurrencia (256) y pacing por lotes
  según `max_rate_pps`; timeout por conexión configurable (3 s por defecto).
  Evidencia por host: tabla `puerto ↔ estado`.
- **Qué no hace:** no usa raw sockets (half-open/idle scan).

### `nmap_bin` (si nmap está instalado)
- **Qué hace:** el mismo alcance delegando en nmap:
  `nmap -Pn -sT -sV --version-light --open --max-rate <ROE> -oX -`.
- **Por qué:** `-sV` identifica producto/versión con las firmas mantenidas por
  la comunidad — hipótesis de versión mucho mejores que un banner crudo.
- **Con qué:** `subprocess` + parseo del XML (`xml.etree`); el XML completo
  queda como evidencia y las versiones alimentan el inventario.
- **Qué no hace:** no usa `-sS` (SYN, requiere privilegios) ni scripts NSE
  (pueden ser intrusivos).

## Fase 3 · Servicios

### `banner_grab`
- **Qué hace:** conecta a los puertos "de texto" (ftp, ssh, telnet, smtp, pop3,
  imap, ingreslock, vnc, irc) y lee el saludo; en 6379 (Redis) envía `PING`.
- **Por qué:** el banner pre-autenticación es reconocimiento gratuito (software,
  versión, hostname) y en Redis el `+PONG` **confirma** acceso sin credenciales:
  vulnerabilidad real, no hipótesis.
- **Con qué:** sockets asyncio crudos; lectura hasta doble CRLF, silencio de
  1,5 s o 2048 bytes; saneado de bytes no imprimibles antes de guardar.
- **Qué no hace:** no envía comandos que muten estado (solo `PING`, de lectura).

### `tls_probe`
- **Qué hace:** handshake TLS **sin validación** (necesario en labs con
  certificados autofirmados) para obtener versión, cifra y certificado; y un
  segundo handshake con la pila de confianza del sistema para saber si un
  cliente normal lo aceptaría.
- **Por qué:** separa "qué ofrece el servidor" de "lo que el sistema acepta":
  TLSv1 negociado (hecho confirmado) y certificado no confiable (hecho observado)
  son problemas distintos con remedios distintos.
- **Con qué:** módulo `ssl` de stdlib (`PROTOCOL_TLS_CLIENT`; `CERT_NONE` para la
  sonda, `create_default_context()` para la prueba de confianza). El PEM del
  certificado queda como evidencia.
- **Qué no hace:** no intercepta tráfico de terceros ni hace downgrade attacks.

## Fase 4 · Enumeración

### `ftp_anon`
- **Qué hace:** conecta, lee el banner, intenta `USER anonymous` y, si entra,
  ejecuta `LIST` (solo lectura, máx. 25 entradas).
- **Por qué:** el acceso anónimo es un hallazgo **binario y verificable** — no
  hay la ambigüedad de las versiones por banner. El listado queda en evidencia
  para que el analista decida qué expone.
- **Con qué:** `ftplib` (stdlib) en modo pasivo. La transcripción completa
  (banner → login → LIST) es la evidencia.
- **Qué no hace:** no prueba contraseñas, no descarga archivos, no intenta
  escribir (`STOR`).

### `ssh_version`
- **Qué hace:** parsea el banner SSH ya capturado (`SSH-x.y-...`) para extraer
  producto y versión.
- **Por qué:** una versión antigua es un **dato para investigar** (hipótesis),
  nunca una conclusión: el informe lo marca como tal y sugiere contrastar contra
  el gestor de paquetes del equipo (`dpkg -l`, `rpm -qa`...).
- **Con qué:** regex sobre el banner + comparación semver tolerante (la regla
  `SRV-SSH-OLDVER` dispara con versiones < 4.9, típicas de labs antiguos).
- **Qué no hace:** no enumera algoritmos ni fuerza autenticación (queda para F2
  con pruebas propias, porque la negociación SSH2 cruda es frágil).

### `http_headers`
- **Qué hace:** `GET /` con redirecciones seguidas; registra estado, cabeceras,
  cookies (flags `secure`/`httponly`), título de la página y qué cabeceras de
  seguridad faltan (CSP, XCTO, XFO, Referrer-Policy, Permissions-Policy, HSTS
  si es HTTPS).
- **Por qué:** las cabeceras de seguridad ausentes son hechos medibles y
  remedios baratos; el header `Server` es reconocimiento gratuito. Nota clave:
  "falta CSP" **no afirma** que haya XSS — afirma que falta una defensa.
- **Con qué:** `httpx` con `verify=False` a propósito en labs (la validación
  real del certificado la hace `tls_probe` por separado). Evidencia: petición +
  cabeceras + extracto del cuerpo.
- **Qué no hace:** no prueba payloads (XSS/SQLi), no navega el sitio.

### `common_paths`
- **Qué hace:** `GET` a ~20 rutas habituales (`/.git/HEAD`, `/.env`, `/admin`,
  `/server-status`, `/robots.txt`...), guardando evidencia de cada 200/401/403
  y un resumen del resto.
- **Por qué:** las exposiciones clásicas de despliegue descuidado se confirman
  por **contenido**, no solo por código: `/.git/HEAD` solo dispara su regla HIGH
  si el cuerpo empieza con `ref: ` (formato Git válido).
- **Con qué:** `httpx` GET secuencial con ritmo del ROE y
  `follow_redirects=False` para no disparar rutas ajenas.
- **Qué no hace:** no hace dirbusting con wordlists gigantes ni fuzzing — 20
  rutas de alto señal con ritmo controlado.

## Reglas transversales de honestidad

- Un fallo interno de una sonda **no mata el escaneo**: se registra como
  "actividad no completada" con su causa y aparece en el informe.
- El ritmo (`max_rate_pps`) se respeta en TCP, nmap y HTTP.
- **Sin telemetría**: Centinela no contacta ningún servicio externo salvo los
  objetivos del ROE (y el DNS para resolver hostnames).
- Lo que el perfil no incluye (p. ej. rutas web en `fast`) queda dicho en el
  informe: ausencia de hallazgo ≠ ausencia de riesgo.
