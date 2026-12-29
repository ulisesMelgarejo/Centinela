# 01 · Arquitectura: qué es y por qué está así

## Qué es (y qué no es)

Centinela es un escáner de **reconocimiento y enumeración** para hacking ético
autorizado: descubre hosts vivos, escanea puertos TCP, captura banners, enumera
servicios (FTP anónimo, SSH, HTTP) y produce informes estilo laboratorio basados
en evidencia reproducible.

Lo que **no** es:

- No explota vulnerabilidades ni ejecuta payloads.
- No fuerza credenciales (sus únicas "pruebas activas" son el login anónimo de
  FTP y un `PING` de lectura a Redis).
- No escribe ni modifica nada en el objetivo.
- No hace denegación de servicio; respeta un ritmo máximo declarado en el ROE.

## Principios de diseño (y el problema que resuelve cada uno)

### 1. Pipeline determinista por fases, sin modelos de lenguaje

**Problema:** los escáneres "agénticos" dejan las decisiones en manos de un LLM:
coste por escaneo, resultados no reproducibles, dependencia externa y acciones
difíciles de auditar.

**Decisión:** el pipeline es una secuencia fija — descubrimiento → puertos →
servicios → enumeración — con sondas declaradas en un registro explícito
(`probes/registry.py`). Mismo objetivo + mismo ROE = mismas acciones; la única
variabilidad es el estado real de la red. Ventaja secundaria: el binario es
autocontenido y funciona sin conexión a servicios externos.

### 2. "Sin evidencia no hay afirmación"

**Problema:** informes que afirman cosas sin poder demostrar cómo se llegó a ello.

**Decisión:** toda salida (de red o de un binario externo) se persiste en
`evidence/` con su comando descriptivo y su SHA-256 **antes** de convertirse en
observación. Las reglas de hallazgos exigen `evidence_required: true` por
defecto: sin evidencia adjunta, la regla no dispara. El informe cierra con un
índice de evidencia (id, archivo, comando, hash) que permite auditar cada
afirmación de punta a punta.

### 3. Estados epistémicos: Observado / Hipótesis / Confirmado

**Problema:** "OpenSSH 4.7 detectado" no significa "OpenSSH 4.7 vulnerable": los
banners pueden falsearse y el binario puede estar parcheado aunque el paquete
anuncie otra cosa.

**Decisión:** cada regla declara su estado y el informe lo verbaliza distinto:

| Estado | Significado | Ejemplo |
|---|---|---|
| **Observado** | Hecho medido directamente; no implica vulnerabilidad | Cabecera CSP ausente |
| **Hipótesis** | Dato que exige verificación manual | Versión leída de un banner |
| **Confirmado** | Verificado activamente por la sonda | Sesión FTP anónima real |

### 4. Enumeración de solo lectura

**Problema:** un escáner que "prueba de todo" es intrusivo y peligroso en labs
frágiles (Metasploitable 2 se cae con facilidad).

**Decisión:** las sondas solo leen. Las únicas escrituras de protocolo son
inofensivas por diseño (`PING` a Redis, `LIST` en FTP sin descargas). No hay
módulos de explotación ni fuerza bruta, y el asistente lo dice explícitamente
antes de confirmar ("NO se hará: explotación, fuerza bruta, escritura o DoS").

### 5. Degradación elegante

**Problema:** herramientas que exigen root + nmap + 5 librerías no sirven para
empezar, y fallan con errores crípticos cuando falta algo.

**Decisión:** cada capacidad opcional tiene sustituto o se omite con registro:

| Falta… | Entonces… |
|---|---|
| `nmap` | el escáner TCP connect nativo (asyncio) hace el trabajo |
| privilegios (root/admin) | se omiten ICMP/SYN; TCP ping cubre el descubrimiento |
| `ping` del sistema | solo TCP ping; queda en "actividades no completadas" |
| extras (`scapy`, `impacket`, `weasyprint`) | la sonda/capacidad se omite |

`centinela doctor` audita la máquina concreta, y el informe lista lo que se
degradó y por qué — "no pude probar" ≠ "no hay riesgo".

### 6. Núcleo agnóstico de la interfaz

El core (pipeline + sondas) no sabe quién lo invoca: recibe un `ScanContext` y
emite eventos de progreso. El CLI directo, el asistente interactivo y una futura
GUI son adaptadores del mismo motor.

## Diagrama general

```
┌──────────────┐    ┌───────────────────────┐
│ CLI / wizard │───▶│ SAFETY GATE           │ roe.yaml vigente + scope guard
└──────────────┘    │ (bloqueante)          │ + ritmo + confirmación humana
                    └───────────┬───────────┘
                                ▼
                    ┌───────────────────────┐      journal.jsonl (checkpoints)
                    │      PIPELINE         │◀──── workspace/ (evidencia,
                    │   4 fases en orden    │      meta.json, audit.jsonl)
                    └───────────┬───────────┘
        cada sonda: ejecuta → guarda evidencia (sha256) → emite Observation
                                ▼
        inventario (vista de observaciones) + motor de reglas (YAML)
                                ▼
                    report.md · report.html (+ pdf opcional)
```

## Módulos (una responsabilidad por módulo)

| Módulo | Responsabilidad |
|---|---|
| `core/models.py` | Tipos de dominio: `Phase`, `Severity`, `Observation`, `Finding`, `ProbeMeta` |
| `core/targets.py` | Parser/normalizador de objetivos: URL, IP, CIDR, rango, hostname |
| `core/inventory.py` | Inventario de hosts/servicios; se reconstruye desde observaciones |
| `core/context.py` | `ScanConfig` + `ScanContext` (todo lo que una sonda necesita) |
| `core/profiles.py`, `portlists.py`, `servicemap.py` | Perfiles, listas de puertos curadas, mapa puerto→servicio |
| `probes/**` | Una carpeta por fase; cada sonda declara su `ProbeMeta` y `run(ctx)` |
| `probes/registry.py` | Selección explícita de sondas según perfil y capacidades |
| `safety/roe.py`, `scope.py`, `ratelimit.py`, `audit.py`, `privs.py` | Gate ético, alcance, ritmo, auditoría, privilegios |
| `evidence/store.py` | Evidencias atómicas numeradas + manifiesto firmado con SHA-256 |
| `storage/workspace.py`, `journal.py` | Un directorio por escaneo; diario para reanudar |
| `findings/engine.py` + `rules/*.yaml` | Motor de reglas declarativas y deduplicación |
| `report/builders.py` + `templates/` | Vista del informe y renderizado (MD/HTML/PDF) |
| `pipeline.py` | Orquestación de fases; aislamiento de errores por sonda |
| `cli/` | `app.py` (comandos), `wizard.py` (asistente), `runner.py` (flujo compartido), `doctor.py` |

## El flujo de una observación (de la red al informe)

1. La sonda conecta/lee y **primero** guarda la evidencia cruda (`evidence.save`)
   → recibe un id `ev-XXXXXX` + SHA-256.
2. Emite una `Observation(probe, host, kind, data, evidence=[ids])`. El contexto
   la registra en `journal.jsonl` y actualiza el inventario — el inventario es
   una **vista** de las observaciones, por eso el `resume` reconstruye todo sin
   re-escanear.
3. Al terminar, `evaluate()` cruza observaciones × reglas YAML y deduplica por
   (regla, host, puerto).
4. El informe se construye leyendo los artefactos del workspace, no la memoria:
   un `centinela report` tardío usa exactamente los mismos datos.

## Reanudación (`resume`)

`journal.jsonl` registra cada `probe_done` (sonda, host) y cada observación. Al
reanudar se recargan las observaciones previas, se reconstruye el inventario y
se saltan los pares (sonda, host) ya completados. Un `Ctrl+C` deja `meta.json`
en estado `interrupted` y `centinela resume -w <nombre>` retoma donde quedó.

## Windows y Linux: diferencias manejadas

- **`ping`**: flags distintas (`-n 1 -w` en Windows, `-c 1 -W` en Linux) y
  `CREATE_NO_WINDOW` para no abrir consolas emergentes.
- **Rechazos TCP**: el proactor de Windows puede reportar el rechazo como
  `ConnectionResetError`; `try_connect` lo clasifica como `closed` igual que
  `ConnectionRefusedError`.
- **Puertos cerrados "silenciados"**: algunos firewalls de Windows descartan el
  RST → el puerto queda `filtered` (timeout). El informe distingue cerrado de
  filtrado: es honestidad, no un bug.
- **Consola legacy (cp1252)**: la CLI usa glifos ASCII-safe; los informes son
  archivos UTF-8 y se ven bien en cualquier editor/navegador.

