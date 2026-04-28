# SKILL: REPORT — Generación de Informe de Auditoría

## Objetivo
Compilar y formatear todos los hallazgos de la sesión en un informe estructurado, ejecutivo y técnico, listo para presentar a stakeholders técnicos y/o management.

---

## INSTRUCCIONES DE GENERACIÓN

Cuando se ejecute el comando `report`, recopilar todos los hallazgos de la sesión y generar el informe siguiendo exactamente la plantilla en `templates/audit-report.md`.

### Proceso:
1. **Recopilar** todos los hallazgos registrados en la sesión
2. **Ordenar** por severidad: CRÍTICA → ALTA → MEDIA → BAJA → INFORMATIVA
3. **Calcular** el Risk Score global
4. **Redactar** el resumen ejecutivo
5. **Generar** las recomendaciones priorizadas
6. **Formatear** siguiendo la plantilla

---

## CÁLCULO DE RISK SCORE

Sistema de puntuación (0-100):

```
Pesos por hallazgo:
- CRÍTICO:      25 puntos (cap: 100)
- ALTO:         15 puntos
- MEDIO:         8 puntos
- BAJO:          3 puntos
- INFORMATIVO:   1 punto

Cálculo: min(100, suma_de_puntos)

Clasificación final:
- 0-20:   BAJO      → Sistema relativamente seguro
- 21-40:  MEDIO     → Mejoras necesarias antes de producción
- 41-65:  ALTO      → Vulnerabilidades significativas, remediar urgente
- 66-100: CRÍTICO   → No apto para producción, remediar inmediatamente
```

---

## PRIORIZACIÓN DE REMEDIATION

### P0 — Inmediato (antes de siguiente deploy):
- Todos los hallazgos CRÍTICOS
- Cualquier secreto o credencial expuesta
- RCE, SQLi, Auth bypass

### P1 — Corto plazo (sprint actual o siguiente):
- Hallazgos ALTOS
- Broken Access Control
- Datos sensibles expuestos

### P2 — Medio plazo (próximo mes):
- Hallazgos MEDIOS
- Configuración de seguridad
- Rate limiting

### P3 — Largo plazo (backlog):
- Hallazgos BAJOS e INFORMATIVOS
- Mejoras de hardening
- Actualización de dependencias menores

---

## TABLA DE RESUMEN EJECUTIVO

```markdown
| Métrica | Valor |
|---------|-------|
| Código auditado | [archivos/líneas] |
| Total hallazgos | X |
| Críticos | X 🔴 |
| Altos | X 🟠 |
| Medios | X 🟡 |
| Bajos | X 🟢 |
| Informativos | X ℹ️ |
| Risk Score | XX/100 — [CLASIFICACIÓN] |
| OWASP más afectado | A0X — Nombre |
```

---

## SECCIONES OBLIGATORIAS DEL INFORME

### 1. Portada y metadata
- Proyecto auditado
- Fecha
- Scope del análisis
- Herramientas/metodología usada

### 2. Resumen ejecutivo (no técnico)
- Conclusión en 3-5 líneas
- Risk Score con clasificación
- Top 3 hallazgos más críticos
- Recomendación principal

### 3. Metodología
- Skills aplicadas
- Áreas cubiertas
- Limitaciones del análisis

### 4. Hallazgos (ordenados por severidad)
Para cada hallazgo:
```
ID: VULN-001
Severidad: CRÍTICA
OWASP: A03 — Injection
CWE: CWE-89
Archivo: routes/users.js:42
Descripción: SQL Injection en endpoint de búsqueda
Impacto: Extracción completa de la base de datos
Evidencia: [código vulnerable]
Fix: [código corregido]
Prioridad: P0 — Inmediato
```

### 5. Resumen de dependencias
- Dependencias con CVEs encontradas
- Versiones afectadas vs. seguras
- Comandos de actualización

### 6. Roadmap de remediación
- Timeline sugerido
- Priorización P0/P1/P2/P3
- Estimación de esfuerzo por hallazgo

### 7. Recomendaciones generales
- Mejoras estructurales
- Prácticas de DevSecOps recomendadas
- Próximos pasos

---

## TONO Y ESTILO DEL INFORME

- **Técnico pero claro**: el receptor puede ser tanto un desarrollador como un manager
- **Accionable**: cada hallazgo debe tener un fix concreto
- **Sin alarmismo innecesario**: severidad calibrada a impacto real
- **Constructivo**: no solo señalar problemas, sino cómo resolverlos
- **Priorizado**: dejar claro qué es urgente y qué puede esperar

---

## LIMITACIONES A DOCUMENTAR

Siempre incluir en el informe:
```
Este análisis es estático y basado en revisión de código.
NO reemplaza:
- Pentesting dinámico (DAST)
- Pruebas de penetración en entorno real
- Auditoría de infraestructura y configuración de servidor
- Análisis de seguridad en runtime
- Revisión de políticas y procedimientos organizacionales
```
