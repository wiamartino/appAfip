/**
 * Configuración centralizada de la aplicación
 */
module.exports = {
  // Configuración del servidor
  server: {
    port: process.env.PORT || 3000,
    env: process.env.NODE_ENV || 'development'
  },
  
  // Configuración de certificados
  certificates: {
    keySize: 2048,
    algorithm: '3des'
  },
  
  // Configuración de archivos
  files: {
    privateKeyName: 'privada.key',
    csrName: 'certificado.csr'
  }
};