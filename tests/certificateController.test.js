const certificateController = require('../controllers/certificateController');
const validator = require('../utils/validator');
const forge = require('node-forge');

// Mock only the validator module
jest.mock('../utils/validator');

describe('Certificate Controller', () => {
  let req, res, next;

  beforeEach(() => {
    req = {
      body: {},
      files: {}
    };
    res = {
      attachment: jest.fn(),
      setHeader: jest.fn(),
      send: jest.fn(),
      pipe: jest.fn()
    };
    next = jest.fn();

    // Reset mocks
    jest.clearAllMocks();
  });

  describe('generateCerts', () => {
    beforeEach(() => {
      req.body = {
        param_c: 'AR',
        param_o: 'Test Org',
        param_cn: 'Test.CN',
        param_snumber: '20309999995'
      };

      validator.sanitizeInput.mockImplementation((input) => input);
      validator.validateCuit.mockReturnValue(true);
      validator.validateOrg.mockReturnValue(true);
      validator.validateCN.mockReturnValue(true);
    });

    it('should validate CUIT and reject invalid', () => {
      validator.validateCuit.mockReturnValue(false);
      
      certificateController.generateCerts(req, res, next);
      
      expect(next).toHaveBeenCalled();
      const error = next.mock.calls[0][0];
      expect(error.message).toBe('CUIT inválido');
      expect(error.status).toBe(400);
    });

    it('should validate organization and reject invalid', () => {
      validator.validateOrg.mockReturnValue(false);
      
      certificateController.generateCerts(req, res, next);
      
      expect(next).toHaveBeenCalled();
      const error = next.mock.calls[0][0];
      expect(error.message).toBe('Organización inválida');
      expect(error.status).toBe(400);
    });

    it('should validate CN and reject invalid', () => {
      validator.validateCN.mockReturnValue(false);
      
      certificateController.generateCerts(req, res, next);
      
      expect(next).toHaveBeenCalled();
      const error = next.mock.calls[0][0];
      expect(error.message).toBe('Common Name inválido');
      expect(error.status).toBe(400);
    });

    it('should sanitize all input fields', () => {
      // Mock response properly to prevent piping errors
      res.pipe = jest.fn().mockReturnThis();
      
      certificateController.generateCerts(req, res, next);
      
      expect(validator.sanitizeInput).toHaveBeenCalledWith('AR');
      expect(validator.sanitizeInput).toHaveBeenCalledWith('Test Org');
      expect(validator.sanitizeInput).toHaveBeenCalledWith('Test.CN');
      expect(validator.sanitizeInput).toHaveBeenCalledWith('20309999995');
    });
  });
  describe('generateP12', () => {
    beforeEach(() => {
      req.body = {
        userp12: 'testuser',
        passp12: 'StrongPass123!'
      };
      req.files = {
        privada: {
          data: Buffer.from('-----BEGIN PRIVATE KEY-----\ntest\n-----END PRIVATE KEY-----'),
          mimetype: 'text/plain',
          size: 1024
        },
        certCRT: {
          data: Buffer.from('-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----'),
          mimetype: 'text/plain',
          size: 1024
        }
      };

      validator.sanitizeInput.mockImplementation((input) => input);
    });

    it('should reject request without files', () => {
      req.files = null;
      
      certificateController.generateP12(req, res, next);
      
      expect(next).toHaveBeenCalled();
      const error = next.mock.calls[0][0];
      expect(error.message).toBe('Faltan archivos requeridos');
      expect(error.status).toBe(400);
    });

    it('should reject request without private key file', () => {
      delete req.files.privada;
      
      certificateController.generateP12(req, res, next);
      
      expect(next).toHaveBeenCalled();
      const error = next.mock.calls[0][0];
      expect(error.message).toBe('Faltan archivos requeridos');
      expect(error.status).toBe(400);
    });

    it('should reject request without certificate file', () => {
      delete req.files.certCRT;
      
      certificateController.generateP12(req, res, next);
      
      expect(next).toHaveBeenCalled();
      const error = next.mock.calls[0][0];
      expect(error.message).toBe('Faltan archivos requeridos');
      expect(error.status).toBe(400);
    });

    it('should reject files with invalid MIME type', () => {
      req.files.privada.mimetype = 'application/pdf';
      
      certificateController.generateP12(req, res, next);
      
      expect(next).toHaveBeenCalled();
      const error = next.mock.calls[0][0];
      expect(error.message).toBe('Tipo de archivo no permitido');
      expect(error.status).toBe(400);
    });

    it('should reject files exceeding size limit', () => {
      req.files.privada.size = 3 * 1024 * 1024; // 3MB
      
      certificateController.generateP12(req, res, next);
      
      expect(next).toHaveBeenCalled();
      const error = next.mock.calls[0][0];
      expect(error.message).toBe('El archivo excede el tamaño máximo permitido');
      expect(error.status).toBe(413);
    });

    it('should reject invalid PEM format for private key', () => {
      // Test with actual invalid PEM data that will cause parsing to fail
      req.files.privada.data = Buffer.from('invalid key data');
      req.files.certCRT.data = Buffer.from('-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----');
      
      certificateController.generateP12(req, res, next);
      
      expect(next).toHaveBeenCalled();
      const error = next.mock.calls[0][0];
      expect(error.message).toBe('Formato de archivo inválido');
      expect(error.status).toBe(400);
    });

    it('should sanitize username but not password', () => {
      // Mock response objects to prevent errors
      res.pipe = jest.fn().mockReturnThis();
      
      // Just verify the function is called with the username
      certificateController.generateP12(req, res, next);
      
      expect(validator.sanitizeInput).toHaveBeenCalledWith('testuser');
      // Password should not be sanitized - verify it wasn't called with password
      const calls = validator.sanitizeInput.mock.calls;
      const passwordCalled = calls.some(call => call[0] === 'StrongPass123!');
      expect(passwordCalled).toBe(false);
    });
  });
});
