# 00 · Índice de la documentación

| Doc | Responde a la pregunta | Audiencia principal |
|---|---|---|
| [01-arquitectura.md](01-arquitectura.md) | ¿Qué es Centinela y **por qué** está diseñado así? | Quien mantenga o audite el código |
| [02-metodologia.md](02-metodologia.md) | **Qué** hace exactamente durante un escaneo, fase por fase y sonda por sonda | Operador / analista |
| [03-herramientas.md](03-herramientas.md) | **Con qué** está hecho y por qué cada dependencia | Revisión técnica de dependencias |
| [04-informe-y-reglas.md](04-informe-y-reglas.md) | Cómo se lee el informe y cómo se escriben reglas nuevas | Analista que redacta hallazgos |
| [05-seguridad-roe.md](05-seguridad-roe.md) | Cómo se garantiza que solo se escanea lo autorizado | Todos, antes de operar |

**Orden de lectura sugerido:** 01 → 02 → 04 → 03 → 05. Si vas a escanear una red
real (no un lab aislado), lee 05 primero.

**Convención transversal:** cada sonda y cada decisión de diseño se documenta con
las mismas tres preguntas del informe de laboratorio:

1. **¿Qué hace?** — la acción concreta, sin ambigüedad.
2. **¿Por qué?** — el problema o riesgo que aborda y qué NO implica.
3. **¿Con qué?** — la técnica, protocolo o librería exacta.

Documentos de apoyo (fuera de `docs/`): `README.md` (instalación y uso rápido),
`examples/roe.example.yaml` (plantilla de ROE comentada),
`examples/demo_target.py` (objetivo de práctica para localhost).
