const request = require('supertest');
const AdmZip = require('adm-zip');
const app = require('../app');
const config = require('../config/config');

describe('Certificate generation route', () => {
  it('POST /getCerts should return a zip with expected files', async () => {
    const res = await request(app)
      .post('/getCerts')
      .send({
        param_c: 'AR',
        param_o: 'Mi Org',
        param_cn: 'Mi CN',
        param_snumber: '20301234567'
      });

    // Should be an attachment (zip stream)
    expect(res.status).toBe(200);
    expect(res.headers['content-disposition']).toContain('attachment');

    // Parse zip and assert files exist
    const zip = new AdmZip(res.body);
    const entries = zip.getEntries().map(e => e.entryName);
    expect(entries).toContain(config.files.privateKeyName);
    expect(entries).toContain(config.files.csrName);
  });

  it('POST /getCerts should fail with invalid CUIT', async () => {
    const res = await request(app)
      .post('/getCerts')
      .set('Accept', 'application/json')
      .send({
        param_c: 'AR',
        param_o: 'Mi Org',
        param_cn: 'Mi CN',
        param_snumber: '123' // invalid length
      });

    expect(res.status).toBe(400);
    expect(res.type).toBe('application/json');
    expect(res.body).toHaveProperty('error');
    expect(res.body.error).toHaveProperty('message');
  });

  it('POST /getCerts should fail with invalid organization', async () => {
    const res = await request(app)
      .post('/getCerts')
      .set('Accept', 'application/json')
      .send({
        param_c: 'AR',
        param_o: '',
        param_cn: 'Mi CN',
        param_snumber: '20301234567'
      });

    expect(res.status).toBe(400);
    expect(res.type).toBe('application/json');
    expect(res.body).toHaveProperty('error');
  });

  it('POST /getCerts should fail with invalid CN', async () => {
    const res = await request(app)
      .post('/getCerts')
      .set('Accept', 'application/json')
      .send({
        param_c: 'AR',
        param_o: 'Mi Org',
        param_cn: '',
        param_snumber: '20301234567'
      });

    expect(res.status).toBe(400);
    expect(res.type).toBe('application/json');
    expect(res.body).toHaveProperty('error');
  });
});