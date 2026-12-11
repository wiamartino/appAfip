const request = require('supertest');
const AdmZip = require('adm-zip');
const forge = require('node-forge');
const app = require('../app');
const config = require('../config/config');

const VALID_CUIT = '20301234563';

// supertest no bufferiza respuestas binarias como application/zip por defecto
function binaryParser(res, callback) {
  const chunks = [];
  res.on('data', (chunk) => chunks.push(chunk));
  res.on('end', () => callback(null, Buffer.concat(chunks)));
}

function postCerts(fields) {
  return request(app)
    .post('/getCerts')
    .set('Accept', 'application/json')
    .send({
      param_c: 'AR',
      param_o: 'Test-Organization',
      param_cn: 'Test.CN',
      param_snumber: VALID_CUIT,
      ...fields,
    })
    .buffer(true)
    .parse(binaryParser);
}

function readZip(res) {
  const zip = new AdmZip(res.body);
  const files = {};
  zip.getEntries().forEach((entry) => {
    files[entry.entryName] = entry.getData().toString('utf8');
  });
  return files;
}

function subjectOf(csr) {
  const byOid = {};
  csr.subject.attributes.forEach((attr) => {
    byOid[attr.type] = forge.util.decodeUtf8(attr.value);
  });
  return byOid;
}

describe('Certificate generation route', () => {
  describe('Successful certificate generation', () => {
    it('returns a zip with the private key and the CSR', async () => {
      const res = await postCerts();

      expect(res.status).toBe(200);
      expect(res.type).toBe('application/zip');
      expect(res.headers['content-disposition']).toContain('certificados - Test-Organization.zip');

      const files = readZip(res);
      expect(Object.keys(files).sort()).toEqual([config.files.csrName, config.files.privateKeyName].sort());
      expect(files[config.files.privateKeyName]).toContain('-----BEGIN RSA PRIVATE KEY-----');
      expect(files[config.files.csrName]).toContain('-----BEGIN CERTIFICATE REQUEST-----');
    });

    it('produces a CSR with the correct subject OIDs (C, O, CN, serialNumber)', async () => {
      const res = await postCerts();
      expect(res.status).toBe(200);

      const files = readZip(res);
      const csr = forge.pki.certificationRequestFromPem(files[config.files.csrName]);
      const subject = subjectOf(csr);

      expect(subject).toEqual({
        '2.5.4.6': 'AR', // countryName
        '2.5.4.10': 'Test-Organization', // organizationName
        '2.5.4.3': 'Test.CN', // commonName
        '2.5.4.5': `CUIT ${VALID_CUIT}`, // serialNumber
      });
      expect(csr.subject.attributes.some((attr) => attr.type === '0.0')).toBe(false);
    });

    it('produces a CSR signed with SHA-256 whose key matches the private key', async () => {
      const res = await postCerts();
      const files = readZip(res);
      const csr = forge.pki.certificationRequestFromPem(files[config.files.csrName]);
      const privateKey = forge.pki.privateKeyFromPem(files[config.files.privateKeyName]);

      expect(csr.verify()).toBe(true);
      expect(forge.pki.oids[csr.siginfo.algorithmOid]).toBe('sha256WithRSAEncryption');
      expect(csr.publicKey.n.equals(privateKey.n)).toBe(true);
      expect(csr.publicKey.n.bitLength()).toBe(config.certificates.keySize);
    });

    it('accepts accents and ñ in organization and CN (UTF8String)', async () => {
      const res = await postCerts({ param_o: 'Año Ñandú S.R.L.', param_cn: 'Facturación' });
      expect(res.status).toBe(200);

      const files = readZip(res);
      const csr = forge.pki.certificationRequestFromPem(files[config.files.csrName]);
      const subject = subjectOf(csr);
      expect(subject['2.5.4.10']).toBe('Año Ñandú S.R.L.');
      expect(subject['2.5.4.3']).toBe('Facturación');

      const org = csr.subject.attributes.find((attr) => attr.type === '2.5.4.10');
      expect(org.valueTagClass).toBe(forge.asn1.Type.UTF8);
    });

    it('accepts a CUIT with dashes and stores it without them', async () => {
      const res = await postCerts({ param_snumber: '20-30123456-3' });
      expect(res.status).toBe(200);

      const files = readZip(res);
      const csr = forge.pki.certificationRequestFromPem(files[config.files.csrName]);
      expect(subjectOf(csr)['2.5.4.5']).toBe(`CUIT ${VALID_CUIT}`);
    });

    it('works with a multipart body, as sent by the browser form', async () => {
      const res = await request(app)
        .post('/getCerts')
        .field('param_c', 'AR')
        .field('param_o', 'Mi Empresa')
        .field('param_cn', 'test')
        .field('param_snumber', VALID_CUIT)
        .buffer(true)
        .parse(binaryParser);

      expect(res.status).toBe(200);
      expect(res.type).toBe('application/zip');
    });
  });

  describe('CUIT validation', () => {
    it('fails with an invalid check digit', async () => {
      const res = await postCerts({ param_snumber: '12345678901' });

      expect(res.status).toBe(400);
      expect(res.type).toBe('application/json');
      expect(JSON.parse(res.body).errors).toEqual([
        { param: 'param_snumber', msg: 'CUIT inválido (dígito verificador incorrecto)' },
      ]);
    });

    it('fails with CUIT too short', async () => {
      const res = await postCerts({ param_snumber: '123456789' });
      expect(res.status).toBe(400);
    });

    it('fails with CUIT too long', async () => {
      const res = await postCerts({ param_snumber: '123456789012' });
      expect(res.status).toBe(400);
    });
  });

  describe('Organization validation', () => {
    it('fails with invalid characters', async () => {
      const res = await postCerts({ param_o: 'Invalid<Tag>' });
      expect(res.status).toBe(400);
      expect(JSON.parse(res.body).errors[0].param).toBe('param_o');
    });

    it('fails when too short', async () => {
      const res = await postCerts({ param_o: 'T' });
      expect(res.status).toBe(400);
    });

    it('fails when longer than 64 characters', async () => {
      const res = await postCerts({ param_o: 'A'.repeat(65) });
      expect(res.status).toBe(400);
    });

    it('accepts allowed symbols', async () => {
      const res = await postCerts({ param_o: 'Valid-Org_123 & Co.' });
      expect(res.status).toBe(200);
    });
  });

  describe('Common Name validation', () => {
    it('fails when too short', async () => {
      const res = await postCerts({ param_cn: 'x' });
      expect(res.status).toBe(400);
      expect(JSON.parse(res.body).errors[0].param).toBe('param_cn');
    });

    it('fails with invalid characters', async () => {
      const res = await postCerts({ param_cn: 'Invalid<Script>' });
      expect(res.status).toBe(400);
    });

    it('accepts dots, dashes and underscores', async () => {
      const res = await postCerts({ param_cn: 'Valid.CN-Name_123' });
      expect(res.status).toBe(200);
    });
  });

  describe('Country code validation', () => {
    it('fails with country code too short', async () => {
      const res = await postCerts({ param_c: 'A' });
      expect(res.status).toBe(400);
    });

    it('fails with country code too long', async () => {
      const res = await postCerts({ param_c: 'ARG' });
      expect(res.status).toBe(400);
    });

    it('fails with a non-alphabetic country code', async () => {
      const res = await postCerts({ param_c: '12' });
      expect(res.status).toBe(400);
    });
  });

  describe('Missing fields', () => {
    it.each(['param_c', 'param_o', 'param_cn', 'param_snumber'])('fails when %s is missing', async (field) => {
      const res = await postCerts({ [field]: undefined });
      expect(res.status).toBe(400);
      expect(JSON.parse(res.body).errors.map((e) => e.param)).toContain(field);
    });
  });
});
