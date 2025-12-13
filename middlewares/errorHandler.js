/**
 * Middleware para manejo centralizado de errores
 */
module.exports = (err, req, res, next) => {
  // Registrar el error
  console.error('Error:', err.message);
  console.error(err.stack);

  // Configurar respuesta de error
  res.locals.message = err.message;
  res.locals.error = req.app.get('env') === 'development' ? err : {};

  const status = err.status || 500;
  res.status(status);

  // Si el cliente acepta JSON, devolver formato JSON
  if (req.accepts('json') && !req.accepts('html')) {
    return res.json({
      error: {
        message: err.message || 'Internal Server Error',
        status,
      }
    });
  }

  // Por defecto, renderizar vista de error HTML
  res.render('error');
};