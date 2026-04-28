# SKILL: AUTH — Autenticación, Autorización y Gestión de Sesiones

## Objetivo
Detectar fallos en los mecanismos de autenticación, autorización, gestión de sesiones y control de acceso en aplicaciones Node.js/JS/TS.

---

## CHECKLIST DE ANÁLISIS

### 1. Autenticación — Login y Registro

```
VERIFICAR:
□ Contraseñas hasheadas con algoritmo adecuado (bcrypt/argon2, mínimo 10 rounds)
□ Sin timing attacks en comparación de credenciales
□ Mensajes de error genéricos (no revelan si el usuario existe)
□ Rate limiting en endpoint de login
□ Bloqueo de cuenta tras N intentos fallidos
□ Validación de fortaleza de contraseña en registro
□ Sin bypass de autenticación con parámetros especiales
```

**Patrones peligrosos:**
```javascript
// ❌ Mensaje diferente según usuario existe o no — user enumeration:
if (!user) res.status(400).json({ error: 'Usuario no encontrado' });
if (!validPass) res.status(400).json({ error: 'Contraseña incorrecta' });

// ✅ CORRECTO — mensaje genérico:
res.status(401).json({ error: 'Credenciales incorrectas' });

// ❌ Sin rate limiting:
app.post('/login', async (req, res) => {
  // No hay limitación de intentos
});

// ✅ CORRECTO:
app.post('/login', loginRateLimiter, async (req, res) => { ... });

// ❌ Comparación vulnerable a timing attack:
if (user.password === req.body.password) { ... }

// ✅ CORRECTO:
const isValid = await bcrypt.compare(req.body.password, user.passwordHash);
```

### 2. Autorización — Control de Acceso

```
VERIFICAR:
□ Middleware de auth en todas las rutas protegidas
□ Verificación de propiedad del recurso (no solo autenticación)
□ Roles verificados en operaciones que lo requieren
□ Sin referencias directas inseguras a objetos (IDOR)
□ Principio de mínimo privilegio en permisos
```

**Patrones peligrosos:**
```javascript
// ❌ IDOR — accede a recursos de otro usuario:
app.get('/api/orders/:id', authenticate, async (req, res) => {
  const order = await Order.findById(req.params.id);
  res.json(order); // No verifica si la order pertenece al usuario
});

// ✅ CORRECTO:
app.get('/api/orders/:id', authenticate, async (req, res) => {
  const order = await Order.findOne({
    _id: req.params.id,
    userId: req.user.id  // Verifica propiedad
  });
  if (!order) return res.status(404).json({ error: 'Not found' });
  res.json(order);
});

// ❌ Ruta admin sin verificación de rol:
app.delete('/api/users/:id', authenticate, deleteUser);

// ✅ CORRECTO:
app.delete('/api/users/:id', authenticate, requireRole('admin'), deleteUser);

// ❌ Autorización solo en frontend (bypasseable):
// No hay verificación backend, solo el frontend oculta el botón
```

### 3. Gestión de Sesiones

```
VERIFICAR:
□ Session ID con suficiente entropía (128+ bits)
□ Session regenerada tras login (previene session fixation)
□ Sessions invalidadas en logout
□ Expiración de sesión configurada
□ Cookies con flags: Secure, HttpOnly, SameSite
□ Sin sessions almacenadas en localStorage (vulnerable a XSS)
```

**Patrones peligrosos:**
```javascript
// ❌ Session fixation — no regenerar session tras login:
app.post('/login', (req, res) => {
  req.session.user = user; // Reutiliza session ID existente
  res.redirect('/dashboard');
});

// ✅ CORRECTO:
app.post('/login', (req, res) => {
  req.session.regenerate((err) => { // Nuevo session ID tras auth
    req.session.user = user;
    res.redirect('/dashboard');
  });
});

// ❌ Cookie sin flags de seguridad:
res.cookie('sessionId', sessionId);

// ✅ CORRECTO:
res.cookie('sessionId', sessionId, {
  httpOnly: true,     // No accesible desde JS
  secure: true,       // Solo HTTPS
  sameSite: 'strict', // Previene CSRF
  maxAge: 3600000     // 1 hora
});

// ❌ Token en localStorage — vulnerable a XSS:
localStorage.setItem('authToken', token);

// ✅ CORRECTO — cookie HttpOnly gestionada por servidor
```

### 4. JWT — JSON Web Tokens

```
VERIFICAR:
□ Secret con alta entropía
□ Expiración configurada (expiresIn)
□ Algoritmo explícito (no acepta 'none')
□ Refresh token rotation implementada
□ Tokens invalidados en logout (blacklist o rotación)
□ Claims validados (iss, aud, sub)
```

**Patrones peligrosos:**
```javascript
// ❌ No validar algoritmo — vulnerable a algorithm confusion:
const decoded = jwt.verify(token, secret);
// Un atacante puede cambiar el algoritmo a 'none'

// ✅ CORRECTO:
const decoded = jwt.verify(token, secret, { algorithms: ['HS256'] });

// ❌ JWT como única invalidación en logout (sin blacklist):
app.post('/logout', (req, res) => {
  res.json({ message: 'Logged out' }); // Token sigue siendo válido
});

// ✅ CORRECTO — con blacklist o short-lived tokens + refresh rotation:
app.post('/logout', authenticate, async (req, res) => {
  await TokenBlacklist.add(req.token, req.tokenExpiry);
  res.json({ message: 'Logged out' });
});
```

### 5. OAuth2 / SSO

```
VERIFICAR:
□ State parameter validado (previene CSRF en OAuth)
□ Redirect URI validada contra lista blanca
□ Code verifier/PKCE en flows públicos
□ Access tokens no almacenados en localStorage
□ Scope mínimo solicitado
```

**Patrones peligrosos:**
```javascript
// ❌ Sin validar state parameter — CSRF en OAuth:
app.get('/auth/callback', async (req, res) => {
  const { code } = req.query; // No verifica req.query.state
  const tokens = await exchangeCode(code);
});

// ✅ CORRECTO:
app.get('/auth/callback', async (req, res) => {
  if (req.query.state !== req.session.oauthState) {
    return res.status(403).json({ error: 'Invalid state' });
  }
  const tokens = await exchangeCode(req.query.code);
});

// ❌ Redirect URI abierta:
const redirectUri = req.query.redirect_uri; // Controlada por atacante

// ✅ CORRECTO:
const allowedRedirects = ['https://myapp.com/callback'];
if (!allowedRedirects.includes(req.query.redirect_uri)) {
  return res.status(400).json({ error: 'Invalid redirect URI' });
}
```

### 6. Recuperación de Contraseña

```
VERIFICAR:
□ Tokens de reset con alta entropía (crypto.randomBytes)
□ Tokens con expiración corta (15-60 minutos)
□ Tokens de un solo uso (invalidar tras uso)
□ Sin enumeración de usuarios en el flujo
□ Rate limiting en el endpoint
□ Tokens enviados solo al email registrado
```

**Patrones peligrosos:**
```javascript
// ❌ Token predecible:
const resetToken = Math.random().toString(36);

// ❌ Sin expiración:
await User.update({ resetToken }, { where: { email } });

// ❌ Token reutilizable:
app.post('/reset-password', async (req, res) => {
  const user = await User.findOne({ resetToken: req.body.token });
  if (user) {
    await user.update({ password: hash(req.body.password) });
    // Token NO se invalida tras uso
  }
});

// ✅ CORRECTO:
const resetToken = crypto.randomBytes(32).toString('hex');
const expiry = new Date(Date.now() + 15 * 60 * 1000); // 15 min

await User.update(
  { resetToken, resetTokenExpiry: expiry },
  { where: { email } }
);

// En el endpoint de reset:
const user = await User.findOne({
  where: {
    resetToken,
    resetTokenExpiry: { [Op.gt]: new Date() } // No expirado
  }
});
if (!user) return res.status(400).json({ error: 'Invalid or expired token' });

await user.update({
  password: await bcrypt.hash(newPassword, 12),
  resetToken: null,      // Invalidar token
  resetTokenExpiry: null
});
```

### 7. Multi-Factor Authentication (MFA)

```
VERIFICAR:
□ MFA disponible para cuentas con acceso sensible
□ Códigos TOTP con ventana de tiempo adecuada (±1 intervalo)
□ Backup codes generados con CSPRNG y almacenados hasheados
□ Sin bypass de MFA en flujos alternativos (OAuth, API keys)
□ Rate limiting en verificación de MFA
```

---

## FORMATO DE REPORTE

```
🔴 [SEVERIDAD] AUTH: [descripción corta]
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
OWASP:         A07 — Identification and Authentication Failures
CWE:           CWE-XXX
Archivo/Línea: auth/login.js:34

CÓDIGO VULNERABLE:
  [fragmento]

IMPACTO:
  [descripción del impacto si se explota]

EXPLOTACIÓN (conceptual):
  [cómo lo exploitaría un atacante]

FIX:
  [código corregido]
```
