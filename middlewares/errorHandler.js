/**
 * Middleware para manejo centralizado de errores
 */
module.exports = (err, req, res, next) => {
  // Registrar el error
  console.error('Error:', err.message);
  if (err.stack) {
    console.error(err.stack);
  }

  // Configurar respuesta de error
  res.locals.message = err.message;
  res.locals.error = req.app.get('env') === 'development' ? err : {};

  const status = err.status || 500;
  res.status(status);

  // Si el cliente acepta JSON, devolver formato JSON
  if (req.accepts('json') && !req.accepts('html')) {
    const errorResponse = {
      error: {
        message: err.message || 'Internal Server Error',
        status,
      }
    };
    
    // Include validation errors array if present
    if (err.validationErrors && Array.isArray(err.validationErrors)) {
      errorResponse.errors = err.validationErrors;
    }
    
    return res.json(errorResponse);
  }

  // Por defecto, renderizar vista de error HTML
  res.render('error');
};