# SKILL: CRYPTO — Análisis de Implementaciones Criptográficas

## Objetivo
Detectar uso de algoritmos débiles, implementaciones incorrectas de criptografía, gestión insegura de claves y errores en el manejo de datos sensibles en código Node.js/JS/TS.

---

## CHECKLIST DE ANÁLISIS

### 1. Algoritmos de Hash
```
PROHIBIDOS para contraseñas:
□ MD5     → crypto.createHash('md5')       — Roto, colisiones triviales
□ SHA1    → crypto.createHash('sha1')      — Roto para seguridad
□ SHA256  → crypto.createHash('sha256')    — NO usar para contraseñas (sin sal, rápido)

ACEPTABLES solo para integridad de datos (NO contraseñas):
✓ SHA256, SHA512 → para checksums, HMAC, firmas digitales

REQUERIDOS para contraseñas:
✓ bcrypt   → bcrypt.hash(password, 12)     — Mínimo 10 rounds, recomendado 12
✓ argon2   → argon2.hash(password)         — Preferido si está disponible
✓ scrypt   → crypto.scrypt(password, salt, 64)
```

**Patrones peligrosos:**
```javascript
// ❌ MD5 para contraseñas — CRÍTICO:
const hash = crypto.createHash('md5').update(password).digest('hex');

// ❌ SHA sin sal — CRÍTICO:
const hash = crypto.createHash('sha256').update(password).digest('hex');

// ❌ bcrypt con rounds demasiado bajos:
bcrypt.hash(password, 1);   // 1 round = trivialmente rompible
bcrypt.hash(password, 5);   // 5 rounds = demasiado bajo

// ✅ CORRECTO:
bcrypt.hash(password, 12);
```

### 2. Cifrado Simétrico
```
PROHIBIDOS:
□ DES  → crypto.createCipheriv('des', ...)     — Roto
□ 3DES → crypto.createCipheriv('des-ede3', ...) — Vulnerable a SWEET32
□ RC4  → crypto.createCipheriv('rc4', ...)      — Roto
□ AES-ECB → crypto.createCipheriv('aes-128-ecb', ...) — No usa IV, inseguro

ACEPTABLES:
✓ AES-256-GCM  → crypto.createCipheriv('aes-256-gcm', key, iv)  — PREFERIDO
✓ AES-256-CBC  → crypto.createCipheriv('aes-256-cbc', key, iv)  — Aceptable con HMAC
✓ ChaCha20-Poly1305 → Si disponible

VERIFICAR:
□ IV/Nonce es aleatorio y único por operación (nunca reutilizado)
□ IV no es hardcodeado ni predecible
□ Longitud de clave adecuada (AES-256 = 32 bytes)
□ Modo GCM incluye verificación de autenticidad (auth tag)
```

**Patrones peligrosos:**
```javascript
// ❌ ECB mode — sin IV, patrones visibles:
const cipher = crypto.createCipheriv('aes-128-ecb', key, '');

// ❌ IV hardcodeado — CRÍTICO:
const iv = Buffer.from('0000000000000000', 'hex');
const cipher = crypto.createCipheriv('aes-256-cbc', key, iv);

// ❌ IV reutilizado:
const iv = Buffer.alloc(16, 0); // siempre el mismo
const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);

// ✅ CORRECTO:
const iv = crypto.randomBytes(16); // IV aleatorio por operación
const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
```

### 3. Generación de Números Aleatorios
```
PROHIBIDOS para seguridad:
□ Math.random()           — NO criptográficamente seguro
□ Date.now()              — Predecible
□ new Date().getTime()    — Predecible

REQUERIDOS:
✓ crypto.randomBytes(n)               — Para claves, tokens, IVs
✓ crypto.randomInt(min, max)          — Para números aleatorios seguros
✓ crypto.randomUUID()                 — Para UUIDs seguros
```

**Patrones peligrosos:**
```javascript
// ❌ Token de reset de contraseña con Math.random() — CRÍTICO:
const token = Math.random().toString(36).substring(2);

// ❌ ID de sesión predecible:
const sessionId = Date.now().toString();

// ❌ UUID no criptográfico:
const id = uuid.v1(); // v1 basado en timestamp, predecible

// ✅ CORRECTO:
const token = crypto.randomBytes(32).toString('hex');
const sessionId = crypto.randomUUID();
```

### 4. JWT (JSON Web Tokens)
```
VERIFICAR:
□ Algoritmo no es 'none'
□ Algoritmo explícito en verificación (no acepta cualquiera)
□ Secret tiene suficiente entropía (mínimo 256 bits = 32 bytes)
□ Token tiene expiración (expiresIn)
□ Se verifica issuer y audience si aplica
□ Tokens se invalidan en logout (blacklist o rotación)
```

**Patrones peligrosos:**
```javascript
// ❌ Algoritmo 'none' — CRÍTICO (permite tokens sin firma):
jwt.verify(token, '', { algorithms: ['none'] });

// ❌ No especificar algoritmos permitidos — ALTA:
jwt.verify(token, secret); // acepta cualquier algoritmo, incluyendo 'none'

// ❌ Secret débil:
jwt.sign(payload, 'secret');
jwt.sign(payload, '123456');

// ❌ Sin expiración:
jwt.sign(payload, secret, {});

// ❌ Secret con entropía baja en producción:
jwt.sign(payload, process.env.JWT_SECRET || 'dev-secret');

// ✅ CORRECTO:
jwt.sign(payload, process.env.JWT_SECRET, {
  algorithm: 'HS256',
  expiresIn: '1h',
  issuer: 'myapp',
  audience: 'myapp-users'
});

jwt.verify(token, process.env.JWT_SECRET, {
  algorithms: ['HS256'], // lista blanca explícita
  issuer: 'myapp',
  audience: 'myapp-users'
});
```

### 5. TLS/HTTPS
```
VERIFICAR:
□ No se deshabilita verificación de certificados
□ No se usan versiones TLS < 1.2
□ HSTS configurado si aplica

PATRONES PELIGROSOS:
```
```javascript
// ❌ Deshabilitar verificación TLS — CRÍTICO (MITM trivial):
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

https.request({ rejectUnauthorized: false }, ...);

axios.create({ httpsAgent: new https.Agent({ rejectUnauthorized: false }) });

// ❌ TLS versiones antiguas:
tls.createServer({ secureProtocol: 'TLSv1_method' }, ...);

// ✅ CORRECTO:
https.request({ rejectUnauthorized: true }, ...); // default, explícito
```

### 6. Gestión de Claves
```
VERIFICAR:
□ Claves no están en el código fuente
□ Claves tienen longitud adecuada
□ Existe proceso de rotación de claves
□ Claves separadas por entorno (dev/staging/prod)
□ Claves sensibles no se loguean

LONGITUDES MÍNIMAS:
- AES: 256 bits (32 bytes)
- RSA: 2048 bits mínimo, 4096 recomendado
- ECDSA: P-256 mínimo, P-384 recomendado
- HMAC: 256 bits (32 bytes)
- JWT secret: 256 bits mínimo
- bcrypt: automático (por diseño)
```

### 7. Comparación de Valores Sensibles
```javascript
// ❌ Comparación directa — timing attack:
if (token === validToken) { ... }
if (providedHash === storedHash) { ... }

// ✅ CORRECTO — comparación en tiempo constante:
crypto.timingSafeEqual(
  Buffer.from(token),
  Buffer.from(validToken)
);
```

---

## FORMATO DE REPORTE

```
🔴 [SEVERIDAD] CRYPTO: [descripción corta]
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Tipo:          Algoritmo débil / IV reutilizado / etc.
CWE:           CWE-327 / CWE-338 / etc.
Archivo/Línea: crypto.js:23

CÓDIGO VULNERABLE:
  [fragmento]

IMPACTO:
  [descripción del impacto real]

FIX:
  [código corregido]
```
