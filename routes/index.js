const express = require('express');
const router = express.Router();
const certificateController = require('../controllers/certificateController');
const rateLimit = require('express-rate-limit');
const { body, validationResult } = require('express-validator');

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

// Validaciones para generación de CSR
const validateGenerateCerts = [
  body('param_c').isString().isLength({ min: 2, max: 2 }).withMessage('Código de país debe tener 2 caracteres'),
  body('param_o').isString().isLength({ min: 2, max: 100 }).trim().escape().withMessage('Organización inválida'),
  body('param_cn').isString().isLength({ min: 3, max: 100 }).trim().escape().withMessage('CN inválido'),
  body('param_snumber').isString().isLength({ min: 11, max: 11 }).withMessage('CUIT debe tener 11 dígitos'),
];

router.post('/getCerts', genLimiter, validateGenerateCerts, (req, res, next) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    const err = new Error(errors.array().map(e => e.msg).join(', '));
    err.status = 400;
    return next(err);
  }
  return certificateController.generateCerts(req, res, next);
});
// Validaciones para generación de P12
const validateGenerateP12 = [
  body('userp12').isString().isLength({ min: 3, max: 100 }).trim().escape().withMessage('Usuario inválido'),
  body('passp12').isString().isLength({ min: 6, max: 128 }).withMessage('Contraseña inválida'),
];

router.post('/getP12', genLimiter, validateGenerateP12, (req, res, next) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    const err = new Error(errors.array().map(e => e.msg).join(', '));
    err.status = 400;
    return next(err);
  }
  return certificateController.generateP12(req, res, next);
});

module.exports = router;