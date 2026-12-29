# 05 · Seguridad y ROE: el gate ético

El gate no es decorativo: es una secuencia de verificaciones **bloqueantes** que
se ejecutan antes de que un solo paquete salga.

## Las 9 barreras, en orden

1. **ROE obligatorio**: `load_roe` valida campos obligatorios (proyecto,
   operador, autorizador, vigencia, CIDRs), sintaxis de puertos y fechas ISO.
2. **Vigencia**: un ROE vencido bloquea el escaneo con mensaje explícito
   (renovar con `centinela setup` o el wizard).
3. **Resolución verificada**: los hostnames se resuelven a IP **antes** de
   escanear; un DNS que apunte fuera del alcance no pasa.
4. **Scope guard por objetivo**: cada objetivo expandido se valida contra
   `allowed_cidrs`; si uno falla, se aborta listando todos los infractores.
5. **Rangos siempre bloqueados** (aunque el ROE los liste): `0.0.0.0/8`,
   multicast `224.0.0.0/4`, reservado `240.0.0.0/4`, broadcast y link-local
   `169.254.0.0/16`.
6. **Puertos acotados**: el conjunto final es `perfil ∩ ROE.allowed_ports`
   (cuando el ROE acota); `--ports` del CLI tampoco puede saltarse el ROE.
7. **Ritmo**: `max_rate_pps` gobierna el pacing del connect scan, `nmap
   --max-rate` y las sondas HTTP — cortesía con el objetivo, no opción cosmética.
8. **Confirmación humana**: el wizard muestra una tabla con qué se hará y qué
   **no** se hará, y exige confirmación; `scan -y` la omite solo en modo directo
   (scripting/CI) — la autorización sigue viniendo del ROE firmado.
9. **Auditoría append-only**: `audit.jsonl` registra el inicio (targets, ROE),
   fases y cierre; el informe incrusta el **SHA-256 del ROE** — si alguien edita
   el ROE a posteriori, el hash deja de cuadrar y queda en evidencia.

## El ROE como contrato de datos

```yaml
project, operator, authorized_by   # quién, quién ejecuta, quién responde
valid_from / valid_until           # ventana temporal (se valida contra hoy)
allowed_cidrs                      # SOLO redes propias o asignadas por escrito
allowed_ports                      # opcional: acota aún más el perfil
max_rate_pps                       # cortesía técnica con el objetivo
```

El hash del archivo (`roe.sha256`) viaja en `meta.json`, en la auditoría y en
cada informe generado.

## Qué hacer si…

| Situación | Acción |
|---|---|
| "El ROE no está vigente" | Renueva fechas o recrea con `centinela setup` |
| "Objetivos fuera del alcance" | Corrige el target o amplía el ROE **conscientemente** (el cambio deja rastro: hash nuevo) |
| Escaneo interrumpido (Ctrl+C) | `centinela resume -w <nombre>` — el diario evita repetir trabajo |
| Una sonda falló a mitad de escaneo | Aparece en "actividades no completadas" con la causa; el resto del informe sigue siendo válido |

## Postura de datos

- Todo queda en el **workspace local** (`~/.centinela/workspaces/`).
- **Cero telemetría**: ningún servicio externo es contactado salvo los
  objetivos del ROE y el DNS para resolver hostnames.
- Las evidencias (incluidos datos sensibles como un `.env` expuesto) son
  archivos locales del operador: manejarlos con el mismo cuidado que el
  sistema auditado.
