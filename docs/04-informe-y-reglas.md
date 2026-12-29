# 04 · Informe y reglas de hallazgos

## Anatomía del informe (y por qué existe cada sección)

| Sección | Por qué está ahí |
|---|---|
| **Declaración de uso autorizado** | El informe es evidencia administrativa: quién autorizó, la vigencia y el hash del ROE van incrustados — no se pueden desligar del escaneo |
| **Objetivos del assessment** | Delimita qué se tocó y qué no |
| **Metodología** | Reproducibilidad: perfil aplicado, puertos escaneados, duración por fase |
| **Inventario de puertos y servicios** | Los datos crudos antes de cualquier interpretación |
| **Hallazgos** | Cada uno con: estado epistémico, regla, evidencia (ids), interpretación y remediación |
| **Actividades no completadas** | Distingue "no encontré nada" de "no pude probarlo" (con la causa) |
| **Qué no se puede concluir** | Honestidad técnica fija: evita leer un falso negativo como "está seguro" |
| **Anexo: índice de evidencia** | id, archivo, comando y SHA-256 de cada evidencia — auditoría de punta a punta |

## Cómo leer el estado de un hallazgo

- **Observado** — hecho medido directamente (p. ej. la respuesta HTTP carece de
  CSP). No implica vulnerabilidad; implica una defensa ausente.
- **Hipótesis** — dato que exige verificación manual antes de afirmar nada
  (p. ej. versión por banner: contrasta con `dpkg -l` / `rpm -qa`).
- **Confirmado** — la sonda lo verificó activamente con evidencia (p. ej.
  inició sesión FTP anónima de verdad y listó archivos).

## Formato de una regla (YAML)

| Campo | Obligatorio | Función |
|---|---|---|
| `id` | sí | Identificador estable (`SRV-FTP-ANON`) que aparece en el informe |
| `title` | sí | Texto con placeholders del contexto: `{host}`, `{port}`, `{version}`... |
| `severity` | sí | `critical` / `high` / `medium` / `low` / `info` |
| `status` | sí | `observed` / `hypothesis` / `confirmed` |
| `match.probe` | sí | Sonda que produce la observación |
| `match.conditions` | sí | Lista de condiciones clave-operador-valor |
| `group_by` | no | Claves de deduplicación (por defecto `host` + `port`) |
| `evidence_required` | no | Por defecto `true`: sin evidencia, la regla no dispara |
| `interpretation` | sí | Qué significa y qué **no** implica, en español y acotado |
| `remediation` | recomendado | Acción concreta de mitigación |
| `refs` | no | Referencias (CWE, OWASP...) |

## Operadores de condiciones disponibles

`eq` · `ne` · `in` · `contains` · `lt` · `gt` · `semver_lt` · `exists`.

`semver_lt` extrae el primer número de versión del valor (p. ej.
`"OpenSSH_4.7p1 Debian-8ubuntu1"` → `4.7`) y lo compara contra la referencia —
tolera sufijos de distribución y ausencia de patch.

## Cómo funciona el motor (en 4 pasos)

1. Cada `Observation` genera un contexto de evaluación:
   `{probe, host, kind, **data}`.
2. Para cada regla cuyo `probe` coincida: ¿se cumplen **todas** las condiciones?
3. Si `evidence_required` y la observación no trae evidencia → la regla no
   dispara (un hallazgo sin prueba no existe).
4. Deduplicación por `(rule.id, claves de group_by)`: observaciones repetidas
   fusionan sus evidencias en el mismo hallazgo.

## Receta: añadir una regla nueva

1. **Identifica la observación que la debe disparar**: mira `kind` y `data` en
   `findings.json` o en `journal.jsonl` del workspace.
2. **Añade el bloque YAML** al archivo de su tema
   (`rules/services.yaml`, `rules/web.yaml`, `rules/web_paths.yaml`).
3. **Elige `severity` y `status` con honestidad**: ¿la sonda lo verificó
   activamente? → `confirmed`. ¿Es un dato por contrastar? → `hypothesis`.
   ¿Es un hecho medido sin implicación directa? → `observed`.
4. **Escribe `interpretation` y `remediation` en español, acotadas**: qué se
   verificó, qué NO se probó, y qué hacer.
5. **Prueba**: añade un caso en `tests/test_findings_engine.py` (construye una
   `Observation` sintética y verifica que dispara — y otro que NO dispare).

Ejemplo real (extraído de `rules/web_paths.yaml`):

```yaml
- id: WEB-PATH-GIT
  title: "Repositorio .git expuesto en {base_url}/.git/HEAD"
  severity: high
  status: confirmed
  match:
    probe: common_paths
    conditions:
      - { key: kind, op: eq, value: http_path_hit }
      - { key: path, op: eq, value: /.git/HEAD }
      - { key: status, op: eq, value: 200 }
      - { key: body_head, op: contains, value: "ref:" }
  group_by: [host, port]
  evidence_required: true
  interpretation: >
    La ruta /.git/HEAD respondió 200 con formato válido de referencia Git...
  remediation: >
    Bloquear el acceso a directorios de control de versiones...
  refs:
    cwe: ["CWE-538"]
```

## Extender una sonda (para F2+)

1. Crea `src/centinela/probes/<fase>/<nombre>.py` con una clase que declare su
   `ProbeMeta` (id, fase, intrusividad, privilegios) y `run(self, ctx)`.
2. Regístrala en `probes/registry.py` (lista explícita, sin magia).
3. Respeta la regla de oro: **evidencia primero, observación después**.
4. Añade tests: si toca red, usa un servidor efímero en 127.0.0.1 como hacen
   `tests/test_probes_net.py` y `tests/test_http_probes.py`.
5. Si la sonda puede no estar disponible (dependencia/privilegios), llama
   `ctx.skip(id, motivo)` en vez de fallar.

