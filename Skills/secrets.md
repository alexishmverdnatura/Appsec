# SKILL: SECRETS DETECTION — Credenciales y Datos Sensibles

## Objetivo
Detectar credenciales, tokens, claves API, contraseñas y cualquier dato sensible hardcodeado en el código fuente o expuesto involuntariamente en configuraciones, logs o comentarios.

---

## CATEGORÍAS DE SECRETOS A DETECTAR

### 1. Claves y Tokens de API
```
PATRONES A BUSCAR:

AWS:
- AKIA[0-9A-Z]{16}                    → AWS Access Key ID
- [0-9a-zA-Z/+]{40}                   → AWS Secret Access Key
- 'aws_access_key_id' = '...'

GitHub:
- ghp_[0-9a-zA-Z]{36}                → GitHub Personal Access Token
- github_pat_[0-9a-zA-Z_]{82}        → GitHub Fine-grained PAT

Stripe:
- sk_live_[0-9a-zA-Z]{24}            → Stripe Secret Key (CRÍTICO)
- pk_live_[0-9a-zA-Z]{24}            → Stripe Public Key

Twilio:
- SK[0-9a-zA-Z]{32}                  → Twilio Account SID
- AC[0-9a-zA-Z]{32}                  → Twilio Auth Token

Google:
- AIza[0-9A-Za-z\-_]{35}             → Google API Key
- [0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com → OAuth Client

Sendgrid:
- SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43} → SendGrid API Key

JWT Secrets hardcodeados:
- jwt.sign(payload, 'mysecret')       → Clave JWT en código
- jwt.verify(token, 'password123')
```

### 2. Credenciales de Base de Datos
```
BUSCAR:

Strings de conexión con credenciales:
- mongodb://admin:password@host/db
- postgresql://user:pass@localhost:5432/db
- mysql://root:root@localhost/mydb
- redis://:password@host:6379

Variables con valores directos:
- const DB_PASSWORD = 'SuperSecret123'
- const dbConfig = { password: 'admin123' }
- mongoose.connect('mongodb://user:pass@...')

Sequelize / TypeORM config hardcodeada:
- { dialect: 'mysql', password: 'prod_password_2023' }
```

### 3. Contraseñas Hardcodeadas
```
PATRONES:
- password = 'hardcoded_value'
- passwd: 'value'
- secret = 'value'
- const adminPassword = '...'
- if (password === 'admin123')          → Comparación con valor fijo
- bcrypt.compare(password, '$2b$...')   → Hash hardcodeado
```

### 4. Claves Privadas y Certificados
```
BUSCAR:
- -----BEGIN RSA PRIVATE KEY-----
- -----BEGIN PRIVATE KEY-----
- -----BEGIN EC PRIVATE KEY-----
- -----BEGIN OPENSSH PRIVATE KEY-----
- privateKey = `-----BEGIN...`
- fs.readFileSync('./private.pem')      → Verificar si el .pem está en el repo
```

### 5. Tokens de Autenticación
```
BUSCAR:
- Bearer [token_hardcodeado]
- Authorization: 'Basic ' + Buffer.from('user:pass').toString('base64')
- headers: { 'X-API-Key': 'hardcoded_key' }
- token = 'eyJhbGci...'               → JWT hardcodeado
```

### 6. Secretos en Ficheros de Configuración
```
FICHEROS DE RIESGO ALTO:
□ .env (¿está en .gitignore?)
□ config/database.js
□ config/production.js
□ appsettings.json
□ docker-compose.yml (variables de entorno con valores reales)
□ Dockerfile (ARG o ENV con secretos)
□ .github/workflows/*.yml (secrets en CI/CD)
□ *.config.js con valores hardcodeados

VERIFICAR: ¿Existe .gitignore que excluya estos ficheros?
```

### 7. Datos Sensibles en Logs
```
PATRONES PELIGROSOS:
- console.log(req.body)               → Puede incluir passwords
- console.log(user)                   → Puede incluir hash o datos PII
- logger.info({ password: user.password })
- winston.log('info', req.headers)    → Puede incluir Authorization header
- console.log(`Login: ${username}:${password}`)
```

### 8. Secretos en URLs
```
BUSCAR:
- fetch(`https://api.service.com/endpoint?api_key=HARDCODED`)
- axios.get(`/data?token=${hardcodedToken}`)
- URL con credenciales: https://user:pass@host/path
```

---

## CHECKLIST DE ANÁLISIS

```
□ Buscar strings que parezcan contraseñas o claves (longitud > 16, caracteres mixtos)
□ Revisar todos los archivos de configuración
□ Verificar .gitignore está correctamente configurado
□ Comprobar variables de entorno: ¿se usan process.env.X o valores directos?
□ Revisar comentarios del código (//TODO: change password from 'admin123')
□ Buscar comparaciones directas con strings sensibles
□ Verificar que logs no incluyen datos sensibles
□ Revisar docker-compose, Dockerfiles y CI/CD configs
□ Verificar que package.json no expone datos internos en scripts
```

---

## BUENAS PRÁCTICAS A VERIFICAR

### Uso correcto de variables de entorno:
```javascript
// ✅ CORRECTO:
const jwtSecret = process.env.JWT_SECRET;
if (!jwtSecret) throw new Error('JWT_SECRET not configured');

// ❌ INCORRECTO:
const jwtSecret = process.env.JWT_SECRET || 'fallback_secret_123';
// El fallback hardcodeado es tan peligroso como no usar env var
```

### Validación de que secretos están configurados:
```javascript
// ✅ CORRECTO — validar al arrancar:
const requiredEnvVars = ['DB_PASSWORD', 'JWT_SECRET', 'API_KEY'];
for (const envVar of requiredEnvVars) {
  if (!process.env[envVar]) {
    throw new Error(`Missing required env var: ${envVar}`);
  }
}
```

### Fichero .env.example (sin valores reales):
```
# ✅ DEBE EXISTIR .env.example:
DATABASE_URL=postgresql://user:password@localhost:5432/dbname
JWT_SECRET=your-secret-here
API_KEY=your-api-key-here

# ❌ NUNCA .env con valores reales en el repo
```

---

## FORMATO DE REPORTE

```
🔴 [CRÍTICA] SECRET EXPUESTO: [tipo de secreto]
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Tipo:          API Key / DB Password / Private Key / etc.
Archivo/Línea: config/database.js:15

EVIDENCIA:
  [fragmento con el secreto — ofuscar el valor real si existe]

IMPACTO:
  Acceso no autorizado a [sistema/servicio]. 
  Si el secreto está en historial de Git, debe rotarse inmediatamente.

ACCIÓN INMEDIATA:
  1. Rotar/revocar el secreto comprometido
  2. Eliminar del código y usar process.env.VARIABLE_NAME
  3. Hacer git rebase/filter-branch para limpiar historial si fue commiteado
  4. Auditar accesos usando el secreto comprometido

FIX:
  [código corregido usando variables de entorno]
```

---

## NOTA SOBRE ROTACIÓN DE CREDENCIALES

Cuando se detecta un secreto que puede haber sido commiteado a Git:

1. **Rotar inmediatamente** — aunque no se sepa si fue expuesto
2. **Limpiar historial Git** con `git filter-repo` (no `git filter-branch`, deprecated)
3. **Auditar** el servicio afectado por accesos no autorizados
4. **Notificar** al equipo de seguridad/compliance según política interna
