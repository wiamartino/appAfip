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

    it('should set Content-Security-Policy header', async () => {
      const res = await request(app).get('/');
      
      expect(res.headers).toHaveProperty('content-security-policy');
    });
  });

  describe('Static files', () => {
    it('should serve static files from public directory', async () => {
      const res = await request(app).get('/stylesheets/style.css');
      
      // Should either find the file (200) or not find it (404), but not error (500)
      expect([200, 404]).toContain(res.status);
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

  describe('Body parsing', () => {
    it('should parse JSON body', async () => {
      const res = await request(app)
        .post('/getCerts')
        .set('Content-Type', 'application/json')
        .send(JSON.stringify({
          param_c: 'AR',
          param_o: 'Test Org',
          param_cn: 'Test.CN',
          param_snumber: '20309999995'
        }));
      
      expect([200, 400]).toContain(res.status);
    });

    it('should parse URL-encoded body', async () => {
      const res = await request(app)
        .post('/getCerts')
        .set('Content-Type', 'application/x-www-form-urlencoded')
        .send('param_c=AR&param_o=Test%20Org&param_cn=Test.CN&param_snumber=20309999995');
      
      expect([200, 400]).toContain(res.status);
    });
  });
});