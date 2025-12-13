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
require('dotenv').config();
// Importar config después de cargar dotenv
const config = require('./config/config');

// Rutas
const indexRouter = require('./routes/index');

const app = express();
app.disable('x-powered-by');

// Seguridad
// Seguridad con configuración por defecto. Ajustar CSP sólo si se necesitan CDNs.
app.use(helmet());
// CSP en producción estricto (solo recursos locales)
if (process.env.NODE_ENV === 'production') {
  app.use(
    helmet.contentSecurityPolicy({
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'"],
        fontSrc: ["'self'"],
        imgSrc: ["'self'", 'data:'],
        objectSrc: ["'none'"],
        baseUri: ["'self'"],
        frameAncestors: ["'none'"],
        upgradeInsecureRequests: [],
      },
    })
  );
} else {
  app.use(
    helmet.contentSecurityPolicy({
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", 'https://code.jquery.com', 'https://cdn.jsdelivr.net', 'https://unpkg.com'],
        styleSrc: ["'self'", 'https://fonts.googleapis.com', 'https://unpkg.com', "'unsafe-inline'"],
        fontSrc: ["'self'", 'https://fonts.gstatic.com'],
        imgSrc: ["'self'", 'data:'],
      },
    })
  );
}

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
app.use(express.static(path.join(__dirname, 'public'), { maxAge: '7d', immutable: true }));
app.use(fileUpload({
  limits: { fileSize: 10 * 1024 * 1024 }, // Límite de tamaño de archivo: 10MB
  abortOnLimit: true,
  safeFileNames: true,
  preserveExtension: true,
  useTempFiles: true,
  tempFileDir: '/tmp'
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