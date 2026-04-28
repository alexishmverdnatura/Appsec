# INFORME DE AUDITORÍA DE SEGURIDAD DE CÓDIGO

---

## METADATA

| Campo | Valor |
|-------|-------|
| **Proyecto** | [Nombre del proyecto] |
| **Fecha** | [Fecha de auditoría] |
| **Auditor** | Claude Code Security Auditor |
| **Versión** | 1.0 |
| **Clasificación** | [CONFIDENCIAL / INTERNO] |
| **Scope** | [Archivos/módulos auditados] |

---

## RESUMEN EJECUTIVO

> [3-5 líneas describiendo el estado general de seguridad del código, sin tecnicismos]

### Risk Score Global

```
██████████░░░░░░░░░░  XX/100 — [BAJO / MEDIO / ALTO / CRÍTICO]
```

### Distribución de Hallazgos

| Severidad | Count | Críticos más importantes |
|-----------|-------|--------------------------|
| 🔴 CRÍTICA | X | [Nombre hallazgo] |
| 🟠 ALTA | X | [Nombre hallazgo] |
| 🟡 MEDIA | X | [Nombre hallazgo] |
| 🟢 BAJA | X | — |
| ℹ️ INFORMATIVA | X | — |
| **TOTAL** | **X** | |

### Top 3 Hallazgos

1. **[Nombre]** (CRÍTICO) — [Una línea de descripción]
2. **[Nombre]** (ALTO) — [Una línea de descripción]
3. **[Nombre]** (MEDIO) — [Una línea de descripción]

### Recomendación Principal

> [Una recomendación clara y directa sobre la acción más importante a tomar]

---

## METODOLOGÍA

### Skills Aplicadas
- ✅ SAST — Análisis estático OWASP Top 10
- ✅ Secrets Detection — Credenciales y datos sensibles
- ✅ Dependencies — Análisis de dependencias npm
- ✅ Cryptography — Implementaciones criptográficas
- ✅ Authentication — Auth, autorización y sesiones
- ✅ API Security — Seguridad de endpoints

### Tecnologías Analizadas
- Runtime: Node.js
- Lenguaje: JavaScript / TypeScript
- Framework: [Express / Fastify / Next.js / etc.]
- ORM: [Prisma / Mongoose / Sequelize / etc.]

### Limitaciones
Este análisis es **estático** y basado en revisión de código. No reemplaza:
- Pentesting dinámico (DAST) en entorno real
- Pruebas de penetración de infraestructura
- Análisis de seguridad en runtime
- Auditoría de configuración de servidores y red

---

## HALLAZGOS DETALLADOS

---

### 🔴 HALLAZGOS CRÍTICOS

---

#### VULN-001 — [Nombre del Hallazgo]

| Campo | Valor |
|-------|-------|
| **ID** | VULN-001 |
| **Severidad** | 🔴 CRÍTICA |
| **OWASP** | A0X — [Nombre categoría] |
| **CWE** | CWE-XXX |
| **Archivo** | `ruta/archivo.js:XX` |
| **Prioridad** | P0 — Inmediato |

**Descripción:**
[Descripción clara y concisa de la vulnerabilidad]

**Código Vulnerable:**
```javascript
// Línea XX de archivo.js
[fragmento de código vulnerable]
```

**Impacto:**
[Descripción del impacto si se explota: qué puede hacer un atacante, qué datos o sistemas están en riesgo]

**Explotación (conceptual):**
[Descripción de cómo se explotaría sin proporcionar exploit funcional]

**Fix Recomendado:**
```javascript
// Código corregido
[fragmento de código seguro]
```

**Referencias:**
- [OWASP: enlace relevante]
- [CWE: descripción]

---

### 🟠 HALLAZGOS ALTOS

---

#### VULN-00X — [Nombre del Hallazgo]

| Campo | Valor |
|-------|-------|
| **ID** | VULN-00X |
| **Severidad** | 🟠 ALTA |
| **OWASP** | A0X — [Nombre] |
| **CWE** | CWE-XXX |
| **Archivo** | `ruta/archivo.js:XX` |
| **Prioridad** | P1 — Corto plazo |

**Descripción:** [...]

**Código Vulnerable:**
```javascript
[fragmento]
```

**Impacto:** [...]

**Fix Recomendado:**
```javascript
[código corregido]
```

---

### 🟡 HALLAZGOS MEDIOS

---

#### VULN-00X — [Nombre del Hallazgo]

| Campo | Valor |
|-------|-------|
| **Severidad** | 🟡 MEDIA |
| **Prioridad** | P2 — Medio plazo |

[Mismo formato que hallazgos anteriores]

---

### 🟢 HALLAZGOS BAJOS

---

#### VULN-00X — [Nombre]

| Campo | Valor |
|-------|-------|
| **Severidad** | 🟢 BAJA |
| **Prioridad** | P3 — Backlog |

[Mismo formato]

---

### ℹ️ HALLAZGOS INFORMATIVOS

---

[Buenas prácticas no implementadas, mejoras recomendadas sin ser vulnerabilidades]

---

## ANÁLISIS DE DEPENDENCIAS

### Dependencias con Vulnerabilidades Conocidas

| Paquete | Versión actual | Versión segura | CVE | Severidad |
|---------|---------------|----------------|-----|-----------|
| [paquete] | X.Y.Z | A.B.C | CVE-XXXX | 🔴 Alta |

### Acciones de Actualización

```bash
# Actualizar dependencias vulnerables:
npm update [paquete]

# Auditoría completa:
npm audit
npm audit fix
```

---

## ROADMAP DE REMEDIACIÓN

### P0 — Inmediato (antes del próximo deploy)

| ID | Hallazgo | Esfuerzo estimado |
|----|----------|-------------------|
| VULN-001 | [Nombre] | [Horas] |

### P1 — Corto plazo (sprint actual/siguiente)

| ID | Hallazgo | Esfuerzo estimado |
|----|----------|-------------------|
| VULN-00X | [Nombre] | [Horas] |

### P2 — Medio plazo (próximo mes)

| ID | Hallazgo | Esfuerzo estimado |
|----|----------|-------------------|
| VULN-00X | [Nombre] | [Horas] |

### P3 — Largo plazo (backlog)

| ID | Hallazgo | Esfuerzo estimado |
|----|----------|-------------------|
| VULN-00X | [Nombre] | [Horas] |

---

## RECOMENDACIONES GENERALES

### Arquitectura y DevSecOps

1. **Integrar análisis de seguridad en CI/CD**: Ejecutar auditorías automáticas en cada PR
2. **Dependency updates automatizados**: Configurar Dependabot o Renovate
3. **Secret scanning**: Configurar git hooks pre-commit para detectar secretos antes del commit
4. **Security headers**: Implementar helmet.js en todos los servicios Express

### Prácticas de Desarrollo Seguro

1. **Input validation**: Adoptar Zod o Joi como estándar para todos los endpoints
2. **Error handling**: Implementar error handler centralizado con sanitización de mensajes
3. **Logging**: Revisar todos los console.log para eliminar datos sensibles
4. **Code reviews**: Incluir checklist de seguridad en el proceso de PR

### Próximas Auditorías Recomendadas

- [ ] Auditoría dinámica (DAST) con OWASP ZAP
- [ ] Revisión de infraestructura y configuración Docker/nginx
- [ ] Auditoría de permisos de base de datos
- [ ] Análisis de secretos en historial de Git

---

*Informe generado por Claude Code Security Auditor*
*Fecha: [Fecha] | Versión del proyecto: [versión]*
