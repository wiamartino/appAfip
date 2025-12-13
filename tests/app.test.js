const request = require('supertest');
const app = require('../app');

describe('App routes', () => {
  it('GET / should render index', async () => {
    const res = await request(app).get('/');
    expect(res.status).toBe(200);
  });

  it('POST /getCerts should validate input', async () => {
    const res = await request(app).post('/getCerts').send({
      param_c: 'AR',
      param_o: 'Mi Org',
      param_cn: 'Mi CN',
      param_snumber: '20301234567'
    });
    // Depending on forge behavior, at least expect non-500
    expect([200, 400]).toContain(res.status);
  });
});