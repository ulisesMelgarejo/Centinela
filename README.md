# Centinela

**Escáner de reconocimiento y enumeración para hacking ético autorizado.**
Multiplataforma (Linux + Windows), un solo binario, **cero modelos de lenguaje**:
pipeline determinista, reglas declarativas e informes estilo laboratorio basados
en **evidencia reproducible** (comando exacto + salida cruda + SHA-256).

> ⚠️ **Regla de oro:** sin un ROE (Reglamento de Enfrentamiento) vigente y firmado,
> Centinela no escanea nada. Úsalo **exclusivamente** sobre sistemas propios o con
> autorización escrita (labs, CTF, tus servidores).

## Filosofía

- **"Sin evidencia no hay afirmación"**: toda observación se guarda con su comando,
  su salida y su hash antes de interpretarse.
- Estados epistémicos en los hallazgos: **Observado** (hecho medido) ·
  **Hipótesis** (exige verificación manual) · **Confirmado** (verificado activamente).
- **Enumeración de solo lectura**: nada de explotación, fuerza bruta ni escritura.
- Degradación elegante: sin `nmap` usa su propio escáner TCP asíncrono; sin
  privilegios omite ICMP/SYN y lo documenta en el informe.

## Documentación

| Doc | Contenido |
|---|---|
| [`docs/01-arquitectura.md`](docs/01-arquitectura.md) | Qué es y **por qué** cada decisión de diseño |
| [`docs/02-metodologia.md`](docs/02-metodologia.md) | **Qué** hace en cada fase y sonda (qué / por qué / con qué / qué no) |
| [`docs/03-herramientas.md`](docs/03-herramientas.md) | **Con qué** está hecho y justificación de cada dependencia |
| [`docs/04-informe-y-reglas.md`](docs/04-informe-y-reglas.md) | Cómo leer el informe y escribir reglas nuevas |
| [`docs/05-seguridad-roe.md`](docs/05-seguridad-roe.md) | El gate ético: ROE, alcance, ritmo y auditoría |

## Instalación

```bash
pip install -e .            # núcleo (typer, rich, httpx, jinja2, pyyaml)
pip install -e .[dev]       # + pytest, pyinstaller
pip install -e .[pdf]       # + informes PDF (weasyprint)
```

## Uso

```bash
centinela                   # asistente interactivo (ROE → objetivos → perfil → escaneo)
centinela setup             # crea/actualiza el roe.yaml guiado
centinela scan -t https://app.lab:8443 -t 192.168.56.0/24 -p lab
centinela scans             # lista workspaces
centinela resume -w <nombre>
centinela report -w <nombre> --formats md,html[,pdf]
centinela doctor            # capacidades del entorno
centinela validate-scope -t 127.0.0.1   # valida alcance sin enviar un paquete
```

### Objetivos aceptados (`-t`, repetible)

| Entrada | Comportamiento |
|---|---|
| `https://app.lab:8443` | Objetivo web: host + puerto explícito |
| `http://10.0.0.5` | IP con esquema (añade probes HTTP al 80) |
| `10.0.0.5` | Descubrimiento + puertos + enumeración |
| `10.0.0.0/24` | Barrido de descubrimiento → vivos al pipeline (límite `--max-hosts`) |
| `10.0.0.10-50` | Rango expandido |
| `metasploitable.lab` | Hostname resuelto y verificado contra el alcance |

### Perfiles

| Perfil | Puertos | Enumeración |
|---|---|---|
| `fast` | 20 comunes | sin rutas web |
| `lab` (recomendado) | 100 comunes | completa (FTP anónimo, SSH, HTTP, rutas comunes) |
| `full` | 1-65535 | completa (lento; pocos hosts) |

## El ROE (`roe.yaml`)

```yaml
project: "Lab personal — Metasploitable 2"
operator: "tu-nombre"
authorized_by: "Propietario del laboratorio"
valid_from: "2026-01-01"
valid_until: "2026-12-31"
allowed_cidrs:            # SOLO redes que te pertenecen
  - 192.168.56.0/24
  - 127.0.0.0/8
allowed_ports: ""         # vacío = todos; ej: "21-25,80,443"
max_rate_pps: 50
notes: "Lab aislado en VirtualBox."
```

El *scope guard* rechaza siempre multicast/reservadas y todo lo que no esté en
`allowed_cidrs` — incluida la IP a la que resuelva un hostname.

## Informes

Cada escaneo crea un **workspace** en `~/.centinela/workspaces/<fecha>-<nombre>/`:

```
meta.json               metadatos del escaneo (scan_id, perfil, estado)
journal.jsonl           diario append-only (checkpoints y observaciones; permite reanudar)
audit.jsonl             auditoría append-only de acciones
evidence/               evidencias crudas numeradas
evidence_manifest.jsonl índice firmado con SHA-256
inventory.json          inventario de hosts/servicios
findings.json           hallazgos serializados
report.md · report.html informes estilo laboratorio (español)
```

Secciones del informe: declaración de uso autorizado, objetivos, metodología con
duración por fase, inventario de puertos/servicios, hallazgos con evidencia e
interpretación (qué se puede y qué **no** se puede concluir), actividades no
completadas con su causa, y anexo con el índice de evidencia.

## Sondas incluidas (MVP)

| Fase | Sonda | Notas |
|---|---|---|
| Descubrimiento | `icmp_ping`, `tcp_ping_sweep` | rechazo TCP también prueba vida |
| Puertos | `tcp_connect_scan` o `nmap_bin` | nmap si está instalado (-sT -sV) |
| Servicios | `banner_grab`, `tls_probe` | versión expuesta, TLS viejo, cert. no confiable |
| Enumeración | `ftp_anon`, `ssh_version`, `http_headers`, `common_paths` | solo lectura |

## Reglas de hallazgos

YAML declarativo en `src/centinela/findings/rules/`. Ejemplo:

```yaml
- id: SRV-FTP-ANON
  title: "El servicio FTP en {host}:{port} acepta inicio de sesión anónimo"
  severity: high
  status: confirmed
  match:
    probe: ftp_anon
    conditions:
      - { key: kind, op: eq, value: ftp_login }
      - { key: result, op: eq, value: ok }
```

`evidence_required: true` (por defecto) garantiza que **ninguna regla dispara sin
evidencia adjunta**.

## Demo segura (localhost)

```bash
python examples/demo_target.py 8765     # servidor vulnerable de práctica
centinela scan -t http://127.0.0.1:8765 -p lab --ports 8765
```

Deberías ver hallazgos como `.git/HEAD` expuesto, `.env` accesible, CSP ausente,
`Server: Apache/2.2.8` filtrado, etc.

## Ejecutable único (PyInstaller)

```bash
pip install -e .[dev]
pyinstaller --onefile --name centinela --collect-data centinela src/centinela/__main__.py
# Windows: dist/centinela.exe · Linux: dist/centinela (ELF)
```

## Roadmap

- **F2**: SMB opcional (impacket), CVSS-lite + salida SARIF, PDF nativo.
- **F3**: delta entre escaneos (riesgo nuevo vs. anterior), CI de builds.
- **F4 (opcional)**: capa LLM conectable para redacción ejecutiva — el núcleo
  nunca dependerá de ella.

## Limitaciones honestas

- Sin privilegios, ICMP/ARP/SYN no están disponibles: TCP connect cubre el resto.
- Solo IPv4 en el MVP.
- Las versiones por banner son **hipótesis**, no vulnerabilidades confirmadas.
- Puertos "cerrados" en Windows pueden aparecer como "filtrados" si el firewall
  silencia los RST; el informe distingue ambos estados.

## Licencia

MIT. El uso indebido contra sistemas sin autorización es responsabilidad exclusiva
del operador y viola el propósito de la herramienta.
