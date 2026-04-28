# 🛡️ Code Security Auditor

Herramienta de auditoría de seguridad de código para Node.js/JavaScript/TypeScript potenciada por **Claude Code**.

Diseñada para detectar vulnerabilidades antes de que lleguen a producción, siguiendo el **OWASP Top 10 2021** y buenas prácticas de AppSec.

---

## 🚀 Inicio rápido

```bash
# En la raíz del proyecto a auditar, ejecutar:
claude

# Luego usar los comandos de auditoría:
audit <pega aquí tu código o indica el fichero>
```

---

## 📋 Comandos

| Comando | Descripción |
|---------|-------------|
| `audit <código>` | Auditoría completa (todas las áreas) |
| `audit:sast <código>` | Análisis estático OWASP Top 10 |
| `audit:secrets <código>` | Búsqueda de credenciales hardcodeadas |
| `audit:deps <package.json>` | Análisis de dependencias npm |
| `audit:crypto <código>` | Análisis criptográfico |
| `audit:auth <código>` | Autenticación y autorización |
| `audit:api <código>` | Seguridad de endpoints API |
| `audit:full <ruta>` | Auditoría completa de repositorio |
| `report` | Genera el informe final de la sesión |
| `fix <hallazgo>` | Código corregido para un hallazgo |
| `explain <hallazgo>` | Explicación detallada con PoC conceptual |

---

## 🎯 Áreas de cobertura

### OWASP Top 10 2021
- ✅ A01 — Broken Access Control
- ✅ A02 — Cryptographic Failures
- ✅ A03 — Injection (SQLi, NoSQLi, Command, SSTI)
- ✅ A04 — Insecure Design
- ✅ A05 — Security Misconfiguration
- ✅ A06 — Vulnerable & Outdated Components
- ✅ A07 — Identification & Authentication Failures
- ✅ A08 — Software & Data Integrity Failures
- ✅ A09 — Security Logging & Monitoring Failures
- ✅ A10 — Server-Side Request Forgery (SSRF)

### Adicionales (Node.js específico)
- ✅ Prototype Pollution
- ✅ ReDoS
- ✅ Mass Assignment
- ✅ JWT misconfiguration
- ✅ Secrets en código y configuración
- ✅ CVEs en dependencias npm

---

## 📁 Estructura del proyecto

```
code-auditor/
├── CLAUDE.md                    ← Cerebro principal
├── skills/
│   ├── sast.md                  ← Análisis estático OWASP
│   ├── secrets.md               ← Detección de secretos
│   ├── dependencies.md          ← Análisis de deps npm
│   ├── crypto.md                ← Criptografía
│   ├── auth.md                  ← Autenticación/autorización
│   ├── api-security.md          ← Seguridad de APIs
│   └── report.md                ← Generación de informes
├── templates/
│   └── audit-report.md          ← Plantilla de informe
└── README.md
```

---

## 💡 Ejemplos de uso

### Auditar un endpoint Express:
```
audit:api

app.post('/login', async (req, res) => {
  const user = await User.findOne({ username: req.body.username });
  if (user.password === req.body.password) {
    res.json({ token: jwt.sign({ id: user.id }, 'mysecret') });
  }
});
```

### Auditar un package.json:
```
audit:deps

[pega el contenido de tu package.json]
```

### Generar informe final:
```
report
```

---

## 📊 Sistema de severidades

| Nivel | Descripción | Acción |
|-------|-------------|--------|
| 🔴 CRÍTICA | Explotación directa, impacto total | Remediar antes del próximo deploy |
| 🟠 ALTA | Impacto significativo con condiciones | Remediar en sprint actual |
| 🟡 MEDIA | Impacto limitado | Remediar próximo mes |
| 🟢 BAJA | Hardening, mejoras menores | Backlog |
| ℹ️ INFO | Buenas prácticas | A considerar |

---

## ⚠️ Disclaimer

Este auditor realiza **análisis estático de código** potenciado por IA. No reemplaza:
- Pentesting dinámico en entorno real
- Auditoría de infraestructura
- Análisis de seguridad en runtime
- Revisión humana especializada para sistemas críticos
