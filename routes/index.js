const express = require('express');
const router = express.Router();
const certificateController = require('../controllers/certificateController');
const rateLimit = require('express-rate-limit');
const { body, validationResult } = require('express-validator');
const validator = require('../utils/validator');

// Limiter específico para rutas que generan/descargan archivos
const genLimiter = rateLimit({
  windowMs: 10 * 60 * 1000,
  max: 100,
  standardHeaders: true,
  legacyHeaders: false,
});

router.get('/', (req, res) => {
  res.render('index');
});

/**
 * Convierte los errores de express-validator en un error 400 con detalle por campo.
 * (En express-validator v7 el nombre del campo está en `path`, no en `param`.)
 */
function handleValidation(req, res, next) {
  const errors = validationResult(req);
  if (errors.isEmpty()) {
    return next();
  }
  const list = errors.array();
  const err = new Error(list.map(e => e.msg).join(', '));
  err.status = 400;
  err.validationErrors = list.map(e => ({
    param: e.path,
    msg: e.msg,
  }));
  return next(err);
}

const { NAME_MIN_LENGTH, NAME_MAX_LENGTH } = validator;

// Validaciones para generación de CSR (mismos límites que utils/validator)
const validateGenerateCerts = [
  body('param_c').isString().trim().isLength({ min: 2, max: 2 }).withMessage('Código de país debe tener 2 caracteres'),
  body('param_o').isString().trim()
    .isLength({ min: NAME_MIN_LENGTH, max: NAME_MAX_LENGTH })
    .withMessage(`La organización debe tener entre ${NAME_MIN_LENGTH} y ${NAME_MAX_LENGTH} caracteres`)
    .bail()
    .custom(validator.validateOrg).withMessage('La organización contiene caracteres no permitidos'),
  body('param_cn').isString().trim()
    .isLength({ min: NAME_MIN_LENGTH, max: NAME_MAX_LENGTH })
    .withMessage(`El Common Name debe tener entre ${NAME_MIN_LENGTH} y ${NAME_MAX_LENGTH} caracteres`)
    .bail()
    .custom(validator.validateCN).withMessage('El Common Name contiene caracteres no permitidos'),
  body('param_snumber').isString().customSanitizer(validator.normalizeCuit)
    .matches(/^\d{11}$/).withMessage('CUIT debe tener 11 dígitos')
    .bail()
    .custom(validator.validateCuit).withMessage('CUIT inválido (dígito verificador incorrecto)'),
];

router.post('/getCerts', genLimiter, validateGenerateCerts, handleValidation, certificateController.generateCerts);

// Validaciones para generación de P12
const validateGenerateP12 = [
  body('userp12').isString().trim().isLength({ min: 3, max: 100 }).withMessage('Usuario inválido (entre 3 y 100 caracteres)'),
  body('passp12').isString().isLength({ min: 6, max: 128 }).withMessage('La contraseña debe tener entre 6 y 128 caracteres'),
];

router.post('/getP12', genLimiter, validateGenerateP12, handleValidation, certificateController.generateP12);

module.exports = router;
