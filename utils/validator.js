/**
 * Utilidades para validación de datos
 */

/**
 * Valida un CUIT argentino
 * @param {string} cuit - CUIT a validar
 * @return {boolean} - true si es válido, false si no
 */
exports.validateCuit = (cuit) => {
    if (!cuit) return false;

    // Eliminar guiones y espacios
    cuit = cuit.toString().replace(/[-\s]/g, '');

    // Verificar longitud y que sean solo números
    if (cuit.length !== 11 || !/^\d+$/.test(cuit)) return false;

    // Algoritmo de validación
    const weights = [5, 4, 3, 2, 7, 6, 5, 4, 3, 2];
    const digits = cuit.split('').map(Number);
    const verifier = digits.pop();

    const sum = digits.reduce((acc, digit, i) => acc + digit * weights[i], 0);
    const calculatedVerifier = 11 - (sum % 11);

    // Ajustar el dígito verificador calculado
    const validVerifier = calculatedVerifier === 11 ? 0 : calculatedVerifier === 10 ? 9 : calculatedVerifier;

    return validVerifier === verifier;
};

/**
 * Sanitiza datos de entrada para prevenir inyecciones
 * @param {string} input - Texto a sanitizar
 * @return {string} - Texto sanitizado
 */
exports.sanitizeInput = (input) => {
  if (!input) return '';
  
  // Convertir a string si no lo es
  input = String(input);
  
  // Remover caracteres peligrosos
  input = input
    .replace(/[<>]/g, '')  // Elimina tags HTML
    .replace(/javascript:/gi, '')  // Previene inyección JS
    .trim();  // Elimina espacios en blanco al inicio y final
  
  return input;
};

/**
 * Valida una entrada de organización
 * @param {string} org - Nombre de la organización
 * @return {boolean} - true si es válido, false si no
 */
exports.validateOrg = (org) => {
  if (!org) return false;
  
  // Convertir a string y limpiar
  org = String(org).trim();
  
  // Verificar longitud mínima y máxima
  if (org.length < 2 || org.length > 100) return false;
  
  // Solo permitir caracteres alfanuméricos, espacios y algunos símbolos
  return /^[a-zA-Z0-9\s\.\-_&]+$/.test(org);
};

/**
 * Valida un nombre común (CN)
 * @param {string} cn - Common Name a validar
 * @return {boolean} - true si es válido, false si no
 */
exports.validateCN = (cn) => {
  if (!cn) return false;
  
  // Convertir a string y limpiar
  cn = String(cn).trim();
  
  // Verificar longitud mínima y máxima
  if (cn.length < 2 || cn.length > 64) return false;
  
  // Solo permitir caracteres alfanuméricos, espacios y algunos símbolos
  return /^[a-zA-Z0-9\s\.\-_&]+$/.test(cn);
};