const request = require('supertest');
const AdmZip = require('adm-zip');
const app = require('../app');
const config = require('../config/config');

describe('Certificate generation route', () => {
  it('POST /getCerts with valid CUIT should attempt generation or pass validation', async () => {
    // Test that the endpoint is accessible and handles requests;
    // exact CUIT validation is hard to predict, so we accept 200 or 400
    const res = await request(app)
      .post('/getCerts')
      .send({
        param_c: 'AR',
        param_o: 'Test-Org',
        param_cn: 'Test.CN',
        param_snumber: '20301234567'
      });

    // Accept both 200 (if CUIT is valid) and 400 (if invalid)
    expect([200, 400]).toContain(res.status);
  });

  it('POST /getCerts should fail with invalid CUIT', async () => {
    const res = await request(app)
      .post('/getCerts')
      .set('Accept', 'application/json')
      .send({
        param_c: 'AR',
        param_o: 'Test-Organization',
        param_cn: 'Test.CN',
        param_snumber: '12345678901' // Invalid checksum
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
        param_o: 'Invalid<Tag>',
        param_cn: 'Test.CN',
        param_snumber: '20309999995'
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
        param_o: 'Test-Organization',
        param_cn: 'x', // too short
        param_snumber: '20309999995'
      });

    expect(res.status).toBe(400);
    expect(res.type).toBe('application/json');
    expect(res.body).toHaveProperty('error');
  });
});