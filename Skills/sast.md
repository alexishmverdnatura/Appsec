# SKILL: SAST — Static Application Security Testing

## Objetivo
Detectar vulnerabilidades de seguridad directamente en el código fuente Node.js/JS/TS mediante análisis estático. Cubre el **OWASP Top 10 2021** completo.

---

## CHECKLIST DE ANÁLISIS

### A01 — Broken Access Control
```
BUSCAR:
□ Rutas sin middleware de autenticación/autorización
□ Acceso a recursos por ID sin verificar que pertenece al usuario (IDOR)
□ Operaciones admin sin verificación de rol
□ Manipulación de rutas (path traversal): req.params + fs.readFile/writeFile
□ CORS demasiado permisivo (origin: '*' en producción)
□ Exposición de métodos HTTP innecesarios

PATRONES PELIGROSOS (JS/TS):
- app.get('/admin', handler) // sin authMiddleware
- User.findById(req.params.id) // sin verificar req.user.id === id
- res.sendFile(req.query.file) // path traversal
- app.use(cors()) // sin configuración
```

### A02 — Cryptographic Failures
```
BUSCAR:
□ Datos sensibles en texto plano (passwords, tokens, PII en DB/logs)
□ Transmisión de datos sin HTTPS forzado
□ Algoritmos débiles: MD5, SHA1 para contraseñas
□ Claves hardcodeadas en código
□ JWT sin expiración o con algoritmo 'none'

PATRONES PELIGROSOS:
- crypto.createHash('md5') // para contraseñas
- jwt.sign(payload, secret, {}) // sin expiresIn
- console.log(req.body.password) // datos sensibles en logs
```

### A03 — Injection
```
BUSCAR:
□ SQL Injection: queries concatenadas sin parametrizar
□ NoSQL Injection: filtros de Mongoose/MongoDB sin sanitizar
□ Command Injection: exec/spawn con input del usuario
□ LDAP Injection
□ XPath Injection
□ Template Injection: render con input del usuario directamente

PATRONES PELIGROSOS:
- db.query(`SELECT * FROM users WHERE id = ${req.params.id}`)
- User.find({ username: req.body.username }) // sin sanitizar
- exec(`ls ${req.query.path}`) // command injection
- eval(req.body.code) // RCE directo
- res.render(req.query.template) // SSTI
```

### A04 — Insecure Design
```
BUSCAR:
□ Lógica de negocio bypasseable
□ Falta de rate limiting en endpoints críticos (login, registro, reset password)
□ Ausencia de validación de estado en flujos multi-paso
□ Funciones de debug/admin expuestas en producción

PATRONES PELIGROSOS:
- /api/reset-password sin rate limiting
- Flags como: if (process.env.NODE_ENV !== 'production') { /* skip auth */ }
```

### A05 — Security Misconfiguration
```
BUSCAR:
□ Express sin helmet()
□ Información de stack en errores (err.stack en response)
□ Directorios de listado habilitados
□ Credenciales por defecto
□ Cabeceras de seguridad ausentes
□ Cookie sin Secure, HttpOnly, SameSite

PATRONES PELIGROSOS:
- app.use(express.static('./')) // expone todo
- res.json({ error: err.stack }) // stack trace expuesto
- res.cookie('session', token) // sin flags de seguridad
- Sin app.use(helmet())
```

### A06 — Vulnerable and Outdated Components
```
BUSCAR:
□ package.json con versiones muy antiguas o con CVEs conocidos
□ Uso de librerías deprecated
□ Dependencias no mantenidas (sin actualizaciones en +2 años)
□ Lockfile ausente (package-lock.json / yarn.lock)

EVALUAR EN: package.json, package-lock.json
```

### A07 — Identification and Authentication Failures
```
BUSCAR:
□ Contraseñas sin hashing o con algoritmo débil
□ JWT sin verificación de firma correcta
□ Sesiones que no se invalidan al logout
□ Sin protección contra fuerza bruta
□ Tokens predecibles o de corta entropía
□ Recuperación de contraseña insegura (respuestas de seguridad, tokens débiles)

PATRONES PELIGROSOS:
- jwt.verify(token, '') // clave vacía
- bcrypt.hashSync(password, 1) // rounds demasiado bajos
- req.session.destroy() sin callback de confirmación
```

### A08 — Software and Data Integrity Failures
```
BUSCAR:
□ Deserialización insegura: JSON.parse de input sin validación
□ Uso de eval() o Function() con datos externos
□ Carga dinámica de módulos con input del usuario: require(req.query.module)
□ Actualizaciones sin verificación de integridad

PATRONES PELIGROSOS:
- require(req.body.plugin)
- const fn = new Function(req.body.code)()
```

### A09 — Security Logging and Monitoring Failures
```
BUSCAR:
□ Ausencia de logging en operaciones sensibles (login, cambio de contraseña, acceso a datos críticos)
□ Logs con datos sensibles incluidos (passwords, tokens completos)
□ Sin alertas en eventos de seguridad
□ Logs solo en consola (sin persistencia)

VERIFICAR:
- ¿Se loguean intentos de login fallidos?
- ¿Se loguea quién accede a qué datos?
- ¿Los logs incluyen datos que no deberían?
```

### A10 — Server-Side Request Forgery (SSRF)
```
BUSCAR:
□ Peticiones HTTP con URL controlada por el usuario
□ Fetch/axios/http.get con req.body.url sin validación
□ Webhooks sin validación de destino
□ Importación de recursos externos con URL del usuario

PATRONES PELIGROSOS:
- fetch(req.body.url) // SSRF directo
- axios.get(req.query.endpoint) // SSRF
- http.get(userProvidedUrl, callback)
```

---

## PATRONES ADICIONALES (NODE.JS ESPECÍFICO)

### Prototype Pollution
```javascript
// VULNERABLE:
function merge(obj, src) {
  for (let key in src) {
    obj[key] = src[key]; // puede contaminar Object.prototype
  }
}
merge({}, JSON.parse(req.body)) // si body tiene __proto__

// También buscar:
- lodash < 4.17.12 (merge, defaultsDeep)
- jQuery < 3.4.0 ($.extend)
```

### ReDoS (Regular Expression Denial of Service)
```javascript
// PATRONES PELIGROSOS — regex con backtracking catastrófico:
/^(a+)+$/.test(userInput)
/([a-zA-Z]+)*/.test(userInput)
/(a|aa)+/.test(userInput)
```

### Mass Assignment
```javascript
// VULNERABLE:
User.create(req.body) // crea usuario con cualquier campo del body
user.update(req.body) // actualiza con cualquier campo

// Buscar ORMs (Mongoose, Sequelize, Prisma) con spread de req.body directo
```

---

## FORMATO DE REPORTE POR HALLAZGO

```
🔴 [SEVERIDAD] NOMBRE DEL HALLAZGO
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
OWASP:         A0X — Nombre categoría
CWE:           CWE-XXX
Archivo/Línea: archivo.js:42

CÓDIGO VULNERABLE:
  [fragmento exacto]

IMPACTO:
  [descripción del impacto si se explota]

EXPLOTACIÓN (conceptual):
  [cómo lo explotaría un atacante]

FIX RECOMENDADO:
  [código corregido]

REFERENCIAS:
  [OWASP, CVE, CWE links si aplica]
```
