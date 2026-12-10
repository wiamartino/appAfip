const express = require('express');
const path = require('path');
const logger = require('morgan');
const cookieParser = require('cookie-parser');
const fileUpload = require('express-fileupload');
const helmet = require('helmet');
const compression = require('compression');
const errorHandler = require('./middlewares/errorHandler');
const rateLimit = require('express-rate-limit');
const favicon = require('serve-favicon');

// Cargar variables de entorno si existe .env
require('dotenv').config({ quiet: true });
// Importar config después de cargar dotenv
const config = require('./config/config');

// Rutas
const indexRouter = require('./routes/index');

const app = express();
app.disable('x-powered-by');

// Detrás de un proxy inverso (TRUST_PROXY) para que req.ip y el rate limiting usen la IP real
const trust = config.server.trustProxy;
if (trust && trust !== 'false') {
  app.set('trust proxy', /^\d+$/.test(trust) ? parseInt(trust, 10) : trust === 'true' ? true : trust);
}

// Seguridad: la página sólo usa recursos locales, así que la CSP es estricta
// en todos los entornos. upgrade-insecure-requests sólo en producción (HTTPS).
const isProduction = process.env.NODE_ENV === 'production';
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'"],
        fontSrc: ["'self'"],
        imgSrc: ["'self'", 'data:'],
        objectSrc: ["'none'"],
        baseUri: ["'self'"],
        formAction: ["'self'"],
        frameAncestors: ["'none'"],
        upgradeInsecureRequests: isProduction ? [] : null,
      },
    },
  })
);

// Compresión para mejorar rendimiento
app.use(compression());

// Rate limiting básico para evitar abuso
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 200,
  standardHeaders: true,
  legacyHeaders: false,
});
app.use(limiter);

// Favicon (asegúrese de que el archivo exista)
try {
  app.use(favicon(path.join(__dirname, 'public', 'images', 'favicon.ico')));
} catch (_) {
  // Si no existe, continuar sin favicon
}

// View engine setup
app.set('views', path.join(__dirname, 'views'));
app.set('view engine', 'ejs');

// Middleware setup
app.use(logger(process.env.NODE_ENV === 'production' ? 'combined' : 'dev'));
app.use(express.json());
app.use(express.urlencoded({ extended: false }));
app.use(cookieParser());
// Sin `immutable`: los nombres de archivo no llevan hash, así que tras un deploy
// los navegadores deben poder revalidar los recursos.
app.use(express.static(path.join(__dirname, 'public'), { maxAge: '1h' }));
// Los archivos (clave y certificado) son chicos: se mantienen en memoria y no se
// escriben en disco, así no quedan claves privadas en archivos temporales.
app.use(fileUpload({
  limits: { fileSize: config.files.maxUploadSize, files: 2 },
  abortOnLimit: true,
  responseOnLimit: 'El archivo excede el tamaño máximo permitido',
  useTempFiles: false
}));

// Rutas
app.use('/', indexRouter);

// Catch 404 and forward to error handler
app.use(function(req, res, next) {
  const err = new Error('Not Found');
  err.status = 404;
  next(err);
});

// Error handler
app.use(errorHandler);

module.exports = app;