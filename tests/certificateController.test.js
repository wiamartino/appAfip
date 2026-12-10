const fs = require('fs');
const path = require('path');
const certificateController = require('../controllers/certificateController');

const VALID_CUIT = '20301234563';
const privatePem = fs.readFileSync(path.join(__dirname, 'fixtures', 'private.pem'));
const certPem = fs.readFileSync(path.join(__dirname, 'fixtures', 'cert.crt'));

describe('Certificate Controller', () => {
  let req, res, next;

  beforeEach(() => {
    req = { body: {}, files: {} };
    res = {
      attachment: jest.fn().mockReturnThis(),
      type: jest.fn().mockReturnThis(),
      send: jest.fn().mockReturnThis(),
    };
    next = jest.fn();
  });

  function expectError(message, status = 400) {
    expect(next).toHaveBeenCalledTimes(1);
    const error = next.mock.calls[0][0];
    expect(error).toBeInstanceOf(Error);
    expect(error.message).toBe(message);
    expect(error.status).toBe(status);
    expect(res.send).not.toHaveBeenCalled();
  }

  describe('generateCerts', () => {
    beforeEach(() => {
      req.body = {
        param_c: 'AR',
        param_o: 'Test Org',
        param_cn: 'Test.CN',
        param_snumber: VALID_CUIT,
      };
    });

    it('rejects an invalid CUIT', async () => {
      req.body.param_snumber = '20301234567';
      await certificateController.generateCerts(req, res, next);
      expectError('CUIT inválido');
    });

    it('rejects an invalid organization', async () => {
      req.body.param_o = 'Bad@Org';
      await certificateController.generateCerts(req, res, next);
      expectError('Organización inválida');
    });

    it('rejects an invalid CN', async () => {
      req.body.param_cn = 'x';
      await certificateController.generateCerts(req, res, next);
      expectError('Common Name inválido');
    });

    it('rejects an invalid country code', async () => {
      req.body.param_c = '1A';
      await certificateController.generateCerts(req, res, next);
      expectError('Código de país inválido');
    });

    it('sends a zip attachment on success', async () => {
      await certificateController.generateCerts(req, res, next);

      expect(next).not.toHaveBeenCalled();
      expect(res.attachment).toHaveBeenCalledWith('certificados - Test Org.zip');
      expect(res.type).toHaveBeenCalledWith('application/zip');
      expect(Buffer.isBuffer(res.send.mock.calls[0][0])).toBe(true);
    });

    it('sanitizes HTML characters out of the organization', async () => {
      req.body.param_o = '<Test Org>';
      await certificateController.generateCerts(req, res, next);

      expect(res.attachment).toHaveBeenCalledWith('certificados - Test Org.zip');
    });
  });

  describe('generateP12', () => {
    beforeEach(() => {
      req.body = { userp12: 'testuser', passp12: 'StrongPass123!' };
      req.files = {
        privada: { name: 'privada.key', data: privatePem, mimetype: 'application/octet-stream', size: privatePem.length },
        certCRT: { name: 'cert.crt', data: certPem, mimetype: 'application/x-x509-ca-cert', size: certPem.length },
      };
    });

    it('rejects a request without files', () => {
      req.files = null;
      certificateController.generateP12(req, res, next);
      expectError('Faltan archivos requeridos');
    });

    it('rejects a request without private key file', () => {
      delete req.files.privada;
      certificateController.generateP12(req, res, next);
      expectError('Faltan archivos requeridos');
    });

    it('rejects a request without certificate file', () => {
      delete req.files.certCRT;
      certificateController.generateP12(req, res, next);
      expectError('Faltan archivos requeridos');
    });

    it('rejects several files in the same field', () => {
      req.files.privada = [req.files.privada, req.files.privada];
      certificateController.generateP12(req, res, next);
      expectError('Debe enviar un solo archivo por campo');
    });

    it('rejects files with a disallowed extension', () => {
      req.files.privada.name = 'privada.pdf';
      certificateController.generateP12(req, res, next);
      expectError('Tipo de archivo no permitido');
    });

    it('does not depend on the MIME type sent by the browser', () => {
      req.files.privada.mimetype = 'application/x-iwork-keynote-sffkey';
      certificateController.generateP12(req, res, next);
      expect(next).not.toHaveBeenCalled();
      expect(res.send).toHaveBeenCalled();
    });

    it('rejects files exceeding size limit', () => {
      req.files.privada.size = 3 * 1024 * 1024;
      certificateController.generateP12(req, res, next);
      expectError('El archivo excede el tamaño máximo permitido', 413);
    });

    it('rejects invalid PEM content', () => {
      req.files.privada.data = Buffer.from('invalid key data');
      certificateController.generateP12(req, res, next);
      expectError('Formato de archivo inválido');
    });

    it('rejects empty file content', () => {
      req.files.certCRT.data = Buffer.alloc(0);
      certificateController.generateP12(req, res, next);
      expectError('Formato de archivo inválido');
    });

    it('sends the P12 as an attachment named after the user', () => {
      certificateController.generateP12(req, res, next);

      expect(next).not.toHaveBeenCalled();
      expect(res.attachment).toHaveBeenCalledWith('testuser+store.p12');
      expect(res.type).toHaveBeenCalledWith('application/x-pkcs12');
      expect(Buffer.isBuffer(res.send.mock.calls[0][0])).toBe(true);
    });
  });
});
