# SKILL: API SECURITY — Seguridad en APIs REST/GraphQL (Node.js)

## Objetivo
Auditar la seguridad de endpoints de API REST y GraphQL en aplicaciones Node.js: headers, CORS, rate limiting, validación de input, exposición de datos, y configuración de seguridad general.

---

## CHECKLIST DE ANÁLISIS

### 1. Headers de Seguridad HTTP

```
VERIFICAR — Headers que DEBEN estar presentes:
□ Content-Security-Policy (CSP)
□ X-Content-Type-Options: nosniff
□ X-Frame-Options: DENY / SAMEORIGIN
□ X-XSS-Protection: 0 (moderno) o 1; mode=block
□ Strict-Transport-Security (HSTS) — solo HTTPS
□ Referrer-Policy: strict-origin-when-cross-origin
□ Permissions-Policy

VERIFICAR — Headers que NO deben estar:
□ X-Powered-By: Express (fingerprinting)
□ Server: nginx/1.x.x (fingerprinting)
```

**Patrones peligrosos:**
```javascript
// ❌ Sin helmet() — todos los headers de seguridad ausentes:
const app = express();
// Sin app.use(helmet())

// ❌ X-Powered-By expuesto:
app.use(express.json()); // Por defecto Express envía X-Powered-By

// ✅ CORRECTO:
const helmet = require('helmet');
app.use(helmet()); // Aplica todos los headers de seguridad

app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
    },
  },
  hsts: {
    maxAge: 31536000,
    includeSubDomains: true,
    preload: true
  }
}));

app.disable('x-powered-by'); // Si no se usa helmet completo
```

### 2. CORS — Cross-Origin Resource Sharing

```
VERIFICAR:
□ Origin no es '*' en APIs con autenticación
□ Lista blanca de orígenes explícita
□ Métodos HTTP permitidos son los mínimos necesarios
□ Headers expuestos son los mínimos necesarios
□ Credentials: true solo cuando sea necesario
□ MaxAge configurado para preflight
```

**Patrones peligrosos:**
```javascript
// ❌ CORS totalmente abierto con credenciales — CRÍTICO:
app.use(cors({
  origin: '*',
  credentials: true  // Combinación imposible y peligrosa según spec
}));

// ❌ Reflejo de Origin sin validación:
app.use((req, res, next) => {
  res.header('Access-Control-Allow-Origin', req.headers.origin); // Cualquier origen
  res.header('Access-Control-Allow-Credentials', 'true');
  next();
});

// ❌ Sin configurar CORS en API pública que debería ser privada:
app.use(cors()); // Acepta todos los orígenes

// ✅ CORRECTO:
const allowedOrigins = [
  'https://myapp.com',
  'https://admin.myapp.com',
  process.env.NODE_ENV === 'development' ? 'http://localhost:3000' : null
].filter(Boolean);

app.use(cors({
  origin: (origin, callback) => {
    if (!origin || allowedOrigins.includes(origin)) {
      callback(null, true);
    } else {
      callback(new Error('Not allowed by CORS'));
    }
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE'],
  allowedHeaders: ['Content-Type', 'Authorization'],
  maxAge: 86400
}));
```

### 3. Rate Limiting

```
VERIFICAR — Endpoints que DEBEN tener rate limiting:
□ POST /login, /register, /forgot-password
□ POST /api/auth/*
□ Endpoints de búsqueda o listados pesados
□ Endpoints que envían emails/SMS
□ Cualquier endpoint que invoque servicios externos de pago
□ API global (DoS protection)

VERIFICAR — Configuración:
□ Límites apropiados por tipo de endpoint
□ Respuesta 429 con header Retry-After
□ Rate limit por IP, no solo por usuario
□ Bypass de rate limit por header? (X-Forwarded-For manipulation)
```

**Patrones peligrosos:**
```javascript
// ❌ Sin rate limiting en login:
app.post('/api/auth/login', loginController);

// ❌ Rate limiter bypasseable via X-Forwarded-For:
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  // Sin configurar trustProxy, confía en X-Forwarded-For del cliente
});

// ✅ CORRECTO:
const { rateLimit } = require('express-rate-limit');

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutos
  max: 10,                   // 10 intentos por IP
  message: { error: 'Too many login attempts, try again later' },
  standardHeaders: true,
  legacyHeaders: false,
  // En producción con proxy (nginx, CloudFlare):
  // app.set('trust proxy', 1)
});

app.post('/api/auth/login', loginLimiter, loginController);

// Rate limit global más permisivo:
const globalLimiter = rateLimit({
  windowMs: 60 * 1000, // 1 minuto
  max: 100,
});
app.use('/api/', globalLimiter);
```

### 4. Validación y Sanitización de Input

```
VERIFICAR:
□ Todos los inputs de usuario validados (tipo, formato, longitud)
□ Schemas de validación explícitos (Joi, Zod, Yup, express-validator)
□ Sin confianza implícita en Content-Type del cliente
□ Límites de tamaño en body (body-parser limit)
□ Validación en backend, no solo en frontend
□ Sanitización antes de almacenar/usar en queries
```

**Patrones peligrosos:**
```javascript
// ❌ Sin validación de ningún tipo:
app.post('/api/users', async (req, res) => {
  const user = await User.create(req.body); // Cualquier dato del cliente
  res.json(user);
});

// ❌ Límite de body demasiado alto o sin configurar:
app.use(express.json()); // Default: 100kb — puede ser insuficiente o excesivo
app.use(express.json({ limit: '100mb' })); // DoS por body enorme

// ✅ CORRECTO con Zod:
import { z } from 'zod';

const createUserSchema = z.object({
  username: z.string().min(3).max(50).regex(/^[a-zA-Z0-9_]+$/),
  email: z.string().email().max(255),
  password: z.string().min(8).max(100),
  role: z.enum(['user', 'moderator']).default('user') // Nunca acepta 'admin' del cliente
});

app.post('/api/users', async (req, res) => {
  const result = createUserSchema.safeParse(req.body);
  if (!result.success) {
    return res.status(400).json({ errors: result.error.flatten() });
  }
  const user = await User.create(result.data);
  res.json(user);
});

app.use(express.json({ limit: '1mb' })); // Límite razonable
```

### 5. Exposición de Datos Sensibles en Responses

```
VERIFICAR:
□ Passwords nunca en responses
□ Campos internos (id internos, flags, metadatos) excluidos
□ PII minimizada en respuestas
□ Stack traces no expuestos en producción
□ IDs internos de DB no expuestos (usar UUIDs públicos)
□ Headers de respuesta no revelan tecnología/versión
```

**Patrones peligrosos:**
```javascript
// ❌ Devolver objeto completo de DB (incluye password hash):
app.get('/api/users/me', authenticate, async (req, res) => {
  const user = await User.findById(req.user.id);
  res.json(user); // Incluye passwordHash, __v, createdAt interno, etc.
});

// ❌ Error con stack trace:
app.use((err, req, res, next) => {
  res.status(500).json({ error: err.message, stack: err.stack });
});

// ✅ CORRECTO — proyección explícita:
const user = await User.findById(req.user.id)
  .select('-passwordHash -resetToken -__v -internalFlags');
res.json(user);

// ✅ CORRECTO — serialización explícita:
const userDTO = {
  id: user.id,
  username: user.username,
  email: user.email,
  createdAt: user.createdAt
};
res.json(userDTO);

// ✅ CORRECTO — error handler para producción:
app.use((err, req, res, next) => {
  const isDev = process.env.NODE_ENV === 'development';
  res.status(err.status || 500).json({
    error: isDev ? err.message : 'Internal server error',
    ...(isDev && { stack: err.stack })
  });
});
```

### 6. Mass Assignment

```
VERIFICAR:
□ No se pasan req.body directamente a create/update de ORM
□ Lista blanca de campos permitidos en cada operación
□ Campos sensibles (role, isAdmin, verified) no actualizables por usuario
```

**Patrones peligrosos:**
```javascript
// ❌ Mass assignment — usuario puede asignarse rol admin:
app.put('/api/users/me', authenticate, async (req, res) => {
  await user.update(req.body); // { role: 'admin', isVerified: true }
});

// ✅ CORRECTO — lista blanca:
app.put('/api/users/me', authenticate, async (req, res) => {
  const allowedFields = ['username', 'bio', 'avatarUrl'];
  const updates = Object.fromEntries(
    Object.entries(req.body).filter(([key]) => allowedFields.includes(key))
  );
  await user.update(updates);
});
```

### 7. GraphQL (si aplica)

```
VERIFICAR:
□ Introspection deshabilitada en producción
□ Depth limiting configurado (previene queries anidadas)
□ Rate limiting por complejidad de query
□ Sin batch attacks (query múltiples operaciones)
□ Autorización por campo, no solo por query
```

**Patrones peligrosos:**
```javascript
// ❌ Introspection en producción — revela schema completo:
const server = new ApolloServer({ typeDefs, resolvers });
// Sin deshabilitar introspection

// ❌ Sin límite de profundidad — DoS por query anidada:
// query { user { posts { comments { user { posts { ... } } } } } }

// ✅ CORRECTO:
const server = new ApolloServer({
  typeDefs,
  resolvers,
  introspection: process.env.NODE_ENV === 'development',
  plugins: [
    ApolloServerPluginLandingPageDisabled() // en producción
  ]
});

// Con graphql-depth-limit:
const depthLimit = require('graphql-depth-limit');
validationRules: [depthLimit(5)]
```

### 8. File Upload

```
VERIFICAR:
□ Validación de tipo MIME (no confiar en extensión)
□ Límite de tamaño de fichero
□ Nombres de fichero sanitizados (no path traversal)
□ Ficheros almacenados fuera del webroot
□ Sin ejecución de ficheros subidos
□ Escaneo de malware si aplica
```

**Patrones peligrosos:**
```javascript
// ❌ Guardar con nombre original del usuario:
app.post('/upload', upload.single('file'), (req, res) => {
  const filename = req.file.originalname; // '../../../etc/passwd'
  fs.renameSync(req.file.path, `./uploads/${filename}`);
});

// ❌ Sin validar tipo de fichero:
const upload = multer({ dest: 'uploads/' }); // Acepta cualquier fichero

// ✅ CORRECTO:
const { v4: uuidv4 } = require('uuid');
const path = require('path');

const upload = multer({
  dest: '/tmp/uploads/',
  limits: { fileSize: 5 * 1024 * 1024 }, // 5MB
  fileFilter: (req, file, cb) => {
    const allowed = ['image/jpeg', 'image/png', 'image/webp'];
    if (allowed.includes(file.mimetype)) {
      cb(null, true);
    } else {
      cb(new Error('Invalid file type'));
    }
  }
});

app.post('/upload', authenticate, upload.single('file'), (req, res) => {
  const ext = path.extname(req.file.originalname).toLowerCase();
  const safeName = `${uuidv4()}${ext}`; // Nombre seguro, sin path original
  // Mover a ubicación fuera del webroot
  fs.renameSync(req.file.path, path.join('/var/app/storage/', safeName));
  res.json({ filename: safeName });
});
```

---

## FORMATO DE REPORTE

```
🟡 [SEVERIDAD] API: [descripción corta]
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
OWASP:         A0X — Nombre
Endpoint:      POST /api/endpoint
Archivo/Línea: routes/api.js:55

CÓDIGO VULNERABLE:
  [fragmento]

IMPACTO:
  [descripción del impacto]

FIX:
  [código corregido]
```
