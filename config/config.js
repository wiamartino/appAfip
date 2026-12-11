/**
 * Configuración centralizada de la aplicación
 */
module.exports = {
  // Configuración del servidor
  server: {
    port: parseInt(process.env.PORT, 10) || 3000,
    env: process.env.NODE_ENV || 'development',
    // Valor para app.set('trust proxy'): número de proxies, lista de IPs o 'false'.
    // Necesario detrás de un proxy inverso para que el rate limiting use la IP real.
    trustProxy: process.env.TRUST_PROXY || ''
  },

  // Configuración de certificados
  certificates: {
    keySize: 2048,
    algorithm: '3des'
  },

  // Configuración de archivos
  files: {
    privateKeyName: 'privada.key',
    csrName: 'certificado.csr',
    maxUploadSize: 2 * 1024 * 1024 // 2MB por archivo
  }
};
