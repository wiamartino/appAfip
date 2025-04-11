const express = require('express');
const path = require('path');
const logger = require('morgan');
const cookieParser = require('cookie-parser');
const bodyParser = require('body-parser');
const fileUpload = require('express-fileupload');
const helmet = require('helmet');
const compression = require('compression');
const config = require('./config/config');
const errorHandler = require('./middlewares/errorHandler');

// Cargar variables de entorno si existe .env
require('dotenv').config();

// Rutas
const indexRouter = require('./routes/index');

const app = express();

// Seguridad
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "https://code.jquery.com", "https://cdn.jsdelivr.net", "https://unpkg.com"],
      styleSrc: ["'self'", "https://fonts.googleapis.com", "https://unpkg.com", "'unsafe-inline'"],
      fontSrc: ["'self'", "https://fonts.gstatic.com"],
      imgSrc: ["'self'", "data:"],
    }
  },
  xssFilter: true,
  noSniff: true,
  referrerPolicy: { policy: 'no-referrer-when-downgrade' }
}));

// Compresión para mejorar rendimiento
app.use(compression());

// View engine setup
app.set('views', path.join(__dirname, 'views'));
app.set('view engine', 'ejs');

// Middleware setup
app.use(logger(process.env.NODE_ENV === 'production' ? 'combined' : 'dev'));
app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: false }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));
app.use(fileUpload({
  limits: { fileSize: 10 * 1024 * 1024 }, // Límite de tamaño de archivo: 10MB
  abortOnLimit: true,
  safeFileNames: true,
  preserveExtension: true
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