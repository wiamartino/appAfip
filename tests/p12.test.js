const request = require('supertest');
const path = require('path');
const forge = require('node-forge');
const app = require('../app');

describe('P12 generation route', () => {
  it('POST /getP12 with generated matching key/cert should respond 200', async () => {
    // Generate RSA key pair
    const keys = forge.pki.rsa.generateKeyPair(1024);
    // Create a self-signed certificate
    const cert = forge.pki.createCertificate();
    cert.publicKey = keys.publicKey;
    cert.serialNumber = '01';
    const now = new Date();
    cert.validity.notBefore = new Date(now.getTime() - 1000 * 60);
    cert.validity.notAfter = new Date(now.getTime() + 1000 * 60 * 60);
    const attrs = [{ name: 'commonName', value: 'testuser' }];
    cert.setSubject(attrs);
    cert.setIssuer(attrs);
    cert.sign(keys.privateKey);

    const privatePem = forge.pki.privateKeyToPem(keys.privateKey);
    const certPem = forge.pki.certificateToPem(cert);

    const res = await request(app)
      .post('/getP12')
      .field('userp12', 'testuser')
      .field('passp12', 'StrongPass123!')
      .attach('privada', Buffer.from(privatePem), { filename: 'private.pem', contentType: 'text/plain' })
      .attach('certCRT', Buffer.from(certPem), { filename: 'cert.crt', contentType: 'text/plain' });

    // If success, check headers; otherwise allow 400 from validation/parse
    expect(res.status).toBe(200);
    expect(res.headers['content-type']).toBe('application/octet-stream');
    expect(res.headers['content-disposition']).toContain('filename=testuser+store.p12');
    expect(Buffer.isBuffer(res.body) || typeof res.body === 'string').toBeTruthy();
  });

  it('POST /getP12 without files should respond 400', async () => {
    const res = await request(app)
      .post('/getP12')
      .set('Accept', 'application/json')
      .field('userp12', 'testuser')
      .field('passp12', 'StrongPass123!');

    expect(res.status).toBe(400);
    expect(res.type).toBe('application/json');
    expect(res.body).toHaveProperty('error');
    expect(res.body.error).toHaveProperty('message');
  });
});