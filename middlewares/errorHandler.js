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

  // Enviar respuesta
  res.status(err.status || 500);
  res.render('error');
};