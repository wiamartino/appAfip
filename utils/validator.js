/**
 * Utilidades para validación de datos
 */

// Letras (incluye acentos y ñ), números, espacios y algunos símbolos comunes
const NAME_PATTERN = /^[\p{L}\p{N}\s.,\-_&]+$/u;

// Límites de X.509 (RFC 5280): ub-organization-name y ub-common-name = 64
exports.NAME_MIN_LENGTH = 2;
exports.NAME_MAX_LENGTH = 64;

/**
 * Normaliza un CUIT quitando guiones y espacios
 * @param {string} cuit
 * @return {string}
 */
exports.normalizeCuit = (cuit) => {
  if (cuit === null || cuit === undefined) { return ''; }
  return String(cuit).replace(/[-\s]/g, '');
};

/**
 * Valida un CUIT argentino
 * @param {string} cuit - CUIT a validar (con o sin guiones)
 * @return {boolean} - true si es válido, false si no
 */
exports.validateCuit = (cuit) => {
  if (!cuit) { return false; }

  cuit = exports.normalizeCuit(cuit);

  // Verificar longitud y que sean solo números
  if (!/^\d{11}$/.test(cuit)) { return false; }

  // Algoritmo de validación (módulo 11)
  const weights = [5, 4, 3, 2, 7, 6, 5, 4, 3, 2];
  const digits = cuit.split('').map(Number);
  const verifier = digits.pop();

  const sum = digits.reduce((acc, digit, i) => acc + digit * weights[i], 0);
  const result = 11 - (sum % 11);

  // 11 => 0. Un resultado de 10 no es un dígito verificador posible: AFIP
  // reasigna el prefijo en esos casos, así que el CUIT es inválido.
  if (result === 10) { return false; }
  const validVerifier = result === 11 ? 0 : result;

  return validVerifier === verifier;
};

/**
 * Sanitiza datos de entrada para prevenir inyecciones
 * @param {string} input - Texto a sanitizar
 * @return {string} - Texto sanitizado
 */
exports.sanitizeInput = (input) => {
  if (input === null || input === undefined || input === '') { return ''; }

  return String(input)
    .replace(/[<>]/g, '') // Elimina tags HTML
    .replace(/javascript:/gi, '') // Previene inyección JS
    .trim();
};

function validateName(value) {
  if (!value) { return false; }
  value = String(value).trim();
  if (value.length < exports.NAME_MIN_LENGTH || value.length > exports.NAME_MAX_LENGTH) { return false; }
  return NAME_PATTERN.test(value);
}

/**
 * Valida una entrada de organización
 * @param {string} org - Nombre de la organización
 * @return {boolean} - true si es válido, false si no
 */
exports.validateOrg = (org) => validateName(org);

/**
 * Valida un nombre común (CN)
 * @param {string} cn - Common Name a validar
 * @return {boolean} - true si es válido, false si no
 */
exports.validateCN = (cn) => validateName(cn);
