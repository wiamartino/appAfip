const request = require('supertest');
const path = require('path');
const fs = require('fs');
const os = require('os');
const forge = require('node-forge');
const app = require('../app');

const PASSWORD = 'StrongPass123!';
const fixturesDir = path.join(__dirname, 'fixtures');
const privatePath = path.join(fixturesDir, 'private.pem');
const certPath = path.join(fixturesDir, 'cert.crt');

function binaryParser(res, callback) {
  const chunks = [];
  res.on('data', (chunk) => chunks.push(chunk));
  res.on('end', () => callback(null, Buffer.concat(chunks)));
}

function createKeyAndCert() {
  const keys = forge.pki.rsa.generateKeyPair(1024);
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  cert.serialNumber = '01';
  const now = new Date();
  cert.validity.notBefore = new Date(now.getTime() - 1000 * 60);
  cert.validity.notAfter = new Date(now.getTime() + 1000 * 60 * 60);
  const attrs = [
    { name: 'commonName', value: 'testuser' },
    { name: 'organizationName', value: 'Test Org' },
    { name: 'countryName', value: 'AR' },
  ];
  cert.setSubject(attrs);
  cert.setIssuer(attrs);
  cert.sign(keys.privateKey, forge.md.sha256.create());
  return {
    privatePem: forge.pki.privateKeyToPem(keys.privateKey),
    certPem: forge.pki.certificateToPem(cert),
  };
}

function readP12(buffer, password) {
  const asn1 = forge.asn1.fromDer(buffer.toString('binary'));
  return forge.pkcs12.pkcs12FromAsn1(asn1, password);
}

function postP12() {
  return request(app)
    .post('/getP12')
    .set('Accept', 'application/json')
    .field('userp12', 'testuser')
    .field('passp12', PASSWORD);
}

describe('P12 generation route', () => {
  describe('Valid P12 generation', () => {
    it('returns a P12 with the key and certificate, protected by the password', async () => {
      const { privatePem, certPem } = createKeyAndCert();

      const res = await postP12()
        .attach('privada', Buffer.from(privatePem), { filename: 'private.key', contentType: 'text/plain' })
        .attach('certCRT', Buffer.from(certPem), { filename: 'cert.crt', contentType: 'text/plain' })
        .buffer(true)
        .parse(binaryParser);

      expect(res.status).toBe(200);
      expect(res.type).toBe('application/x-pkcs12');
      expect(res.headers['content-disposition']).toBe('attachment; filename="testuser+store.p12"');

      const p12 = readP12(res.body, PASSWORD);
      const keyBags = p12.getBags({ bagType: forge.pki.oids.pkcs8ShroudedKeyBag })[forge.pki.oids.pkcs8ShroudedKeyBag];
      const certBags = p12.getBags({ bagType: forge.pki.oids.certBag })[forge.pki.oids.certBag];

      expect(keyBags).toHaveLength(1);
      expect(certBags).toHaveLength(1);
      expect(forge.pki.certificateToPem(certBags[0].cert)).toBe(certPem);
      expect(certBags[0].attributes.friendlyName).toEqual(['testuser']);
      expect(() => readP12(res.body, 'wrong-password')).toThrow();
    });

    it('accepts real browser MIME types (.crt as application/x-x509-ca-cert)', async () => {
      // Sin contentType explícito, supertest usa el MIME por extensión, como un navegador
      const res = await postP12()
        .attach('privada', privatePath)
        .attach('certCRT', certPath)
        .buffer(true)
        .parse(binaryParser);

      expect(res.status).toBe(200);
      expect(res.type).toBe('application/x-pkcs12');
    });

    it('does not leave uploaded files in the temp directory', async () => {
      const tmp = os.tmpdir();
      const before = new Set(fs.readdirSync(tmp));

      await postP12().attach('privada', privatePath).attach('certCRT', certPath);

      const created = fs.readdirSync(tmp).filter((name) => !before.has(name) && name.startsWith('tmp-'));
      expect(created).toEqual([]);
    });

    it('encodes non-ASCII usernames safely in Content-Disposition', async () => {
      const res = await request(app)
        .post('/getP12')
        .field('userp12', 'Łukasz "Facturación"')
        .field('passp12', PASSWORD)
        .attach('privada', privatePath)
        .attach('certCRT', certPath)
        .buffer(true)
        .parse(binaryParser);

      expect(res.status).toBe(200);
      const header = res.headers['content-disposition'];
      expect(header).toMatch(/^attachment; filename=".+"; filename\*=UTF-8''/);
      const encoded = /filename\*=UTF-8''(.+)$/.exec(header)[1];
      expect(decodeURIComponent(encoded)).toBe('Łukasz "Facturación"+store.p12');
    });
  });

  describe('Missing files validation', () => {
    it('responds 400 without files', async () => {
      const res = await postP12();

      expect(res.status).toBe(400);
      expect(res.type).toBe('application/json');
      expect(res.body.error.message).toBe('Faltan archivos requeridos');
    });

    it('responds 400 without private key', async () => {
      const res = await postP12().attach('certCRT', certPath);
      expect(res.status).toBe(400);
      expect(res.body.error.message).toBe('Faltan archivos requeridos');
    });

    it('responds 400 without certificate', async () => {
      const res = await postP12().attach('privada', privatePath);
      expect(res.status).toBe(400);
      expect(res.body.error.message).toBe('Faltan archivos requeridos');
    });
  });

  describe('File validation', () => {
    it('responds 400 with invalid private key content', async () => {
      const res = await postP12()
        .attach('privada', Buffer.from('invalid key data'), { filename: 'private.pem', contentType: 'text/plain' })
        .attach('certCRT', certPath);

      expect(res.status).toBe(400);
      expect(res.body.error.message).toBe('Formato de archivo inválido');
    });

    it('responds 400 with invalid certificate content', async () => {
      const res = await postP12()
        .attach('privada', privatePath)
        .attach('certCRT', Buffer.from('invalid cert data'), { filename: 'cert.crt', contentType: 'text/plain' });

      expect(res.status).toBe(400);
      expect(res.body.error.message).toBe('Formato de archivo inválido');
    });

    it('responds 400 when the key does not match the certificate', async () => {
      const other = createKeyAndCert();
      const res = await postP12()
        .attach('privada', Buffer.from(other.privatePem), { filename: 'other.key' })
        .attach('certCRT', certPath);

      expect(res.status).toBe(400);
      expect(res.body.error.message).toBe('La clave privada no corresponde al certificado');
    });

    it('responds 400 with a disallowed file extension', async () => {
      const res = await postP12()
        .attach('privada', fs.readFileSync(privatePath), { filename: 'private.pdf' })
        .attach('certCRT', certPath);

      expect(res.status).toBe(400);
      expect(res.body.error.message).toBe('Tipo de archivo no permitido');
    });
  });

  describe('Form field validation', () => {
    it('responds 400 with short username', async () => {
      const res = await request(app)
        .post('/getP12')
        .set('Accept', 'application/json')
        .field('userp12', 'ab')
        .field('passp12', PASSWORD);

      expect(res.status).toBe(400);
      expect(res.body.errors).toEqual([{ param: 'userp12', msg: expect.any(String) }]);
    });

    it('responds 400 with short password', async () => {
      const res = await request(app)
        .post('/getP12')
        .set('Accept', 'application/json')
        .field('userp12', 'testuser')
        .field('passp12', '12345');

      expect(res.status).toBe(400);
      expect(res.body.errors).toEqual([{ param: 'passp12', msg: expect.any(String) }]);
    });

    it('responds 400 without username', async () => {
      const res = await request(app)
        .post('/getP12')
        .set('Accept', 'application/json')
        .field('passp12', PASSWORD);

      expect(res.status).toBe(400);
      expect(res.body).toHaveProperty('error');
    });

    it('responds 400 without password', async () => {
      const res = await request(app)
        .post('/getP12')
        .set('Accept', 'application/json')
        .field('userp12', 'testuser');

      expect(res.status).toBe(400);
      expect(res.body).toHaveProperty('error');
    });
  });
});
