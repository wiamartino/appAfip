const errorHandler = require('../middlewares/errorHandler');

describe('Error Handler Middleware', () => {
  let req, res, next, consoleErrorSpy;

  beforeEach(() => {
    req = {
      accepts: jest.fn(),
      app: {
        get: jest.fn()
      }
    };
    res = {
      locals: {},
      status: jest.fn().mockReturnThis(),
      json: jest.fn().mockReturnThis(),
      render: jest.fn().mockReturnThis(),
      headersSent: false
    };
    next = jest.fn();

    // Spy on console.error
    consoleErrorSpy = jest.spyOn(console, 'error').mockImplementation();
  });

  afterEach(() => {
    consoleErrorSpy.mockRestore();
  });

  it('should log error message', () => {
    const error = new Error('Test error');
    errorHandler(error, req, res, next);

    expect(console.error).toHaveBeenCalledWith('Error:', 'Test error');
  });

  it('should log error stack if present', () => {
    const error = new Error('Test error');
    error.stack = 'Error stack trace';
    
    errorHandler(error, req, res, next);

    expect(console.error).toHaveBeenCalledWith('Error stack trace');
  });

  it('should set error message in res.locals', () => {
    const error = new Error('Test error');
    error.status = 400;
    errorHandler(error, req, res, next);

    expect(res.locals.message).toBe('Test error');
  });

  it('should set error object in res.locals for development', () => {
    req.app.get.mockReturnValue('development');
    const error = new Error('Test error');
    
    errorHandler(error, req, res, next);

    expect(res.locals.error).toBe(error);
  });

  it('should set empty error object in res.locals for production', () => {
    req.app.get.mockReturnValue('production');
    const error = new Error('Test error');
    
    errorHandler(error, req, res, next);

    expect(res.locals.error).toEqual({});
  });

  it('should use custom status code from error', () => {
    const error = new Error('Not found');
    error.status = 404;
    
    errorHandler(error, req, res, next);

    expect(res.status).toHaveBeenCalledWith(404);
  });

  it('should default to 500 status code if not specified', () => {
    const error = new Error('Internal error');
    
    errorHandler(error, req, res, next);

    expect(res.status).toHaveBeenCalledWith(500);
  });

  it('should return JSON response when client accepts JSON', () => {
    req.accepts.mockImplementation((type) => type === 'json');
    const error = new Error('Test error');
    error.status = 400;
    
    errorHandler(error, req, res, next);

    expect(res.json).toHaveBeenCalledWith({
      error: {
        message: 'Test error',
        status: 400
      }
    });
    expect(res.render).not.toHaveBeenCalled();
  });

  it('should return JSON with validation errors if present', () => {
    req.accepts.mockImplementation((type) => type === 'json');
    const error = new Error('Validation failed');
    error.status = 400;
    error.validationErrors = [
      { param: 'email', msg: 'Invalid email' },
      { param: 'password', msg: 'Too short' }
    ];
    
    errorHandler(error, req, res, next);

    expect(res.json).toHaveBeenCalledWith({
      error: {
        message: 'Validation failed',
        status: 400
      },
      errors: [
        { param: 'email', msg: 'Invalid email' },
        { param: 'password', msg: 'Too short' }
      ]
    });
  });

  it('should not include validation errors if not an array', () => {
    req.accepts.mockImplementation((type) => type === 'json');
    const error = new Error('Test error');
    error.validationErrors = 'not an array';
    
    errorHandler(error, req, res, next);

    const jsonCall = res.json.mock.calls[0][0];
    expect(jsonCall.errors).toBeUndefined();
  });

  it('should render HTML error page when JSON not accepted', () => {
    req.accepts.mockImplementation((type) => type === 'html');
    const error = new Error('Test error');
    
    errorHandler(error, req, res, next);

    expect(res.render).toHaveBeenCalledWith('error');
    expect(res.json).not.toHaveBeenCalled();
  });

  it('should render HTML when both JSON and HTML are accepted', () => {
    req.accepts.mockReturnValue(true);
    const error = new Error('Test error');
    
    errorHandler(error, req, res, next);

    expect(res.render).toHaveBeenCalledWith('error');
  });

  it('should hide internal error details outside development', () => {
    req.app.get.mockReturnValue('production');
    req.accepts.mockImplementation((type) => type === 'json');
    const error = new Error('ENOENT: /secret/path');

    errorHandler(error, req, res, next);

    expect(res.json).toHaveBeenCalledWith({
      error: { message: 'Internal Server Error', status: 500 }
    });
    expect(res.locals.message).toBe('Internal Server Error');
  });

  it('should show internal error details in development', () => {
    req.app.get.mockReturnValue('development');
    req.accepts.mockImplementation((type) => type === 'json');
    const error = new Error('ENOENT: /secret/path');

    errorHandler(error, req, res, next);

    expect(res.json.mock.calls[0][0].error.message).toBe('ENOENT: /secret/path');
  });

  it('should keep client error messages in production', () => {
    req.app.get.mockReturnValue('production');
    req.accepts.mockImplementation((type) => type === 'json');
    const error = new Error('CUIT inválido');
    error.status = 400;

    errorHandler(error, req, res, next);

    expect(res.json.mock.calls[0][0].error.message).toBe('CUIT inválido');
  });

  it('should delegate to Express when headers were already sent', () => {
    res.headersSent = true;
    const error = new Error('Stream failed');

    errorHandler(error, req, res, next);

    expect(next).toHaveBeenCalledWith(error);
    expect(res.status).not.toHaveBeenCalled();
    expect(res.render).not.toHaveBeenCalled();
  });

  it('should default to Internal Server Error message for 500 errors without message', () => {
    req.accepts.mockImplementation((type) => type === 'json');
    const error = new Error();
    
    errorHandler(error, req, res, next);

    expect(res.json).toHaveBeenCalledWith({
      error: {
        message: 'Internal Server Error',
        status: 500
      }
    });
  });
});
