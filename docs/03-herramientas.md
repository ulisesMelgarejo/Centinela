# 03 · Herramientas: con qué está hecho

## Dependencias núcleo (5, mínimo deliberado)

| Dependencia | Para qué | Por qué ella y no otra |
|---|---|---|
| `typer` | CLI con tipado | Comandos robustos con mínima ceremonia; `--help` automático |
| `rich` | Tablas, wizard, paneles, colores | UX de terminal seria sin escribir una TUI manual |
| `httpx` | Sondas HTTP | Timeouts sanos por defecto, `verify` paramétrico (labs con autofirmados) |
| `jinja2` | Plantillas de informe | Estándar de facto; separa el formato de los datos |
| `pyyaml` | ROE + reglas de hallazgos | Configuración declarativa legible y auditable |

**Regla de decisión:** si la stdlib lo hace bien, no hay dependencia nueva.
Cada dependencia adicional es superficie de mantenimiento y de ataque de
cadena de suministro; estas cinco cubren lo que la stdlib no cubre bien.

## La stdlib hace el trabajo pesado

| Módulo stdlib | Uso | Por qué alcanza |
|---|---|---|
| `asyncio` + `socket` | Escaneo TCP, banners | Connect scan concurrente **sin scapy ni raw sockets** (sin privilegios) |
| `ssl` | `tls_probe` | Versiones, cifras y certificados sin `cryptography` |
| `ftplib` | `ftp_anon` | Cliente FTP completo (modo pasivo, LIST) listo para usar |
| `subprocess` | `ping`, `nmap` | Integración con binarios del sistema, sin reinventarlos |
| `hashlib` | SHA-256 de evidencias | Integridad verificable de cada afirmación |
| `ipaddress` + `socket.getaddrinfo` | CIDR/rangos/DNS | Validación de redes hecha correctamente |
| `xml.etree` | Parseo del XML de nmap | Sin parser externo |
| `json`, `pathlib`, `logging` | Artefactos, rutas, logs | — |

## Extras opcionales (y su degradación)

| Extra | Aporta | Si falta |
|---|---|---|
| `nmap` (binario del sistema) | `-sV` con firmas de versiones | `tcp_connect_scan` nativo |
| `scapy` (extra) | ARP/SYN scan sin nmap | se omite (F2) |
| `impacket` (extra `smb`) | Enumeración SMB | se omite (F2) |
| `weasyprint` (extra `pdf`) | `report.pdf` | el informe queda en MD/HTML |

`centinela doctor` audita todo esto en la máquina concreta — incluidos los
extras presentes pero rotos (p. ej. weasyprint sin librerías GTK).

## Decisiones negativas (por qué NO ciertas dependencias)

- **paramiko:** solo serviría para enumerar algoritmos SSH; el banner ya da la
  hipótesis de versión. La negociación SSH2 cruda es frágil: se evaluará en F2
  con pruebas propias antes de aceptar la dependencia.
- **scapy para todo:** los raw sockets requieren privilegios y romperían la
  promesa de "funciona como usuario normal"; connect scan es suficiente en labs.
- **requests:** httpx ofrece timeouts más sanos por defecto y una API de
  verificación TLS más limpia para labs.
- **SDKs de LLM:** el núcleo es determinista. La capa LLM (F4) sería opcional,
  aislada y desactivable — el escaneo nunca dependerá de ella.
- **Cualquier servicio en la nube:** cero telemetría; los datos del objetivo
  solo viven en el workspace local.

## Pruebas y empaquetado

- **pytest** con servidores efímeros **reales** en 127.0.0.1 (HTTPServer en un
  hilo con rutas vulnes, socket crudo que saluda como OpenSSH 4.7): la suite
  prueba integración de verdad, sin mocks frágiles ni red externa.
- **PyInstaller** `--onefile --collect-data centinela`: un `.exe`/ELF por
  plataforma; las plantillas Jinja2 viajan dentro del paquete.
- Escrituras **atómicas** (temporal + `replace`) en evidencias y metadatos: un
  Ctrl+C nunca deja un workspace corrupto.

## Convenciones de código

- `from __future__ import annotations` + type hints en las firmas públicas.
- **Sin magia de importación**: el registro de sondas es una lista explícita;
  añadir una sonda es tocar tres lugares conocidos (archivo, registro, tests).
- Un módulo, una responsabilidad; el acoplamiento va por el `ScanContext`.
