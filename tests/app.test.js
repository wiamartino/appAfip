const request = require('supertest');
const app = require('../app');

describe('App initialization and middleware', () => {
  describe('App structure', () => {
    it('should be an Express application', () => {
      expect(app).toBeDefined();
      expect(typeof app).toBe('function');
    });

    it('should have x-powered-by header disabled', async () => {
      const res = await request(app).get('/');
      expect(res.headers['x-powered-by']).toBeUndefined();
    });
  });

  describe('Security headers', () => {
    it('should set security headers', async () => {
      const res = await request(app).get('/');
      
      // Helmet sets various security headers
      expect(res.headers).toHaveProperty('x-dns-prefetch-control');
      expect(res.headers).toHaveProperty('x-frame-options');
      expect(res.headers).toHaveProperty('x-content-type-options');
    });

    it('should set a strict Content-Security-Policy header', async () => {
      const res = await request(app).get('/');
      const csp = res.headers['content-security-policy'];

      expect(csp).toContain("script-src 'self'");
      expect(csp).toContain("style-src 'self'");
      expect(csp).not.toMatch(/https:\/\//);
    });
  });

  describe('Static files', () => {
    it('should serve static files from public directory', async () => {
      const res = await request(app).get('/scripts/app.js');

      expect(res.status).toBe(200);
      expect(res.headers['cache-control']).not.toContain('immutable');
    });
  });

  describe('Error handling', () => {
    it('should handle 404 errors', async () => {
      const res = await request(app).get('/non-existent-route');
      
      expect(res.status).toBe(404);
    });

    it('should return JSON error when JSON is accepted', async () => {
      const res = await request(app)
        .get('/non-existent-route')
        .set('Accept', 'application/json');
      
      expect(res.status).toBe(404);
      expect(res.type).toMatch(/json/);
      expect(res.body).toHaveProperty('error');
    });

    it('should return HTML error when HTML is accepted', async () => {
      const res = await request(app)
        .get('/non-existent-route')
        .set('Accept', 'text/html');
      
      expect(res.status).toBe(404);
      expect(res.type).toMatch(/html/);
    });
  });

  describe('Routes', () => {
    it('GET / should render index', async () => {
      const res = await request(app).get('/');
      expect(res.status).toBe(200);
      expect(res.type).toMatch(/html/);
    });

    it('POST /getCerts should reject a CUIT with wrong check digit', async () => {
      const res = await request(app).post('/getCerts').send({
        param_c: 'AR',
        param_o: 'Mi Org',
        param_cn: 'Mi CN',
        param_snumber: '20301234567'
      });
      expect(res.status).toBe(400);
    });
  });

  describe('Body parsing', () => {
    it('should parse JSON body', async () => {
      const res = await request(app)
        .post('/getCerts')
        .set('Content-Type', 'application/json')
        .send(JSON.stringify({
          param_c: 'AR',
          param_o: 'Test Org',
          param_cn: 'Test.CN',
          param_snumber: '20301234563'
        }));

      expect(res.status).toBe(200);
      expect(res.type).toBe('application/zip');
    });

    it('should parse URL-encoded body', async () => {
      const res = await request(app)
        .post('/getCerts')
        .set('Content-Type', 'application/x-www-form-urlencoded')
        .send('param_c=AR&param_o=Test%20Org&param_cn=Test.CN&param_snumber=20301234563');

      expect(res.status).toBe(200);
      expect(res.type).toBe('application/zip');
    });
  });
});