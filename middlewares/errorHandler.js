/**
 * Middleware para manejo centralizado de errores
 */
module.exports = (err, req, res, next) => {
  // Registrar el error
  console.error('Error:', err.message);
  if (err.stack) {
    console.error(err.stack);
  }

  const status = err.status || err.statusCode || 500;
  const isDevelopment = req.app.get('env') === 'development';

  // Si la respuesta ya empezó a enviarse no se puede responder de nuevo:
  // delegar en el manejador por defecto de Express, que cierra la conexión.
  if (res.headersSent) {
    return next(err);
  }

  // Los errores internos (5xx) no exponen detalles fuera de desarrollo
  const message = status >= 500 && !isDevelopment
    ? 'Internal Server Error'
    : (err.message || 'Internal Server Error');

  // Configurar respuesta de error
  res.locals.message = message;
  res.locals.error = isDevelopment ? err : {};
  res.status(status);

  // Si el cliente prefiere JSON, devolver formato JSON
  if (req.accepts('json') && !req.accepts('html')) {
    const errorResponse = {
      error: {
        message,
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
  return res.render('error');
};
