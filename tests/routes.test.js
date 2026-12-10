const request = require('supertest');
const app = require('../app');

describe('Routes - index.js', () => {
  describe('GET /', () => {
    it('should render the index page', async () => {
      const res = await request(app).get('/');
      
      expect(res.status).toBe(200);
      expect(res.type).toMatch(/html/);
    });
  });

  describe('POST /getCerts - Validation', () => {
    it('should reject request with missing country code', async () => {
      const res = await request(app)
        .post('/getCerts')
        .set('Accept', 'application/json')
        .send({
          param_o: 'Test Org',
          param_cn: 'Test.CN',
          param_snumber: '20301234563'
        });

      expect(res.status).toBe(400);
      expect(res.body).toHaveProperty('error');
    });

    it('should reject request with invalid country code length', async () => {
      const res = await request(app)
        .post('/getCerts')
        .set('Accept', 'application/json')
        .send({
          param_c: 'ARG', // Should be 2 chars
          param_o: 'Test Org',
          param_cn: 'Test.CN',
          param_snumber: '20301234563'
        });

      expect(res.status).toBe(400);
      expect(res.body).toHaveProperty('error');
    });

    it('should reject request with short organization name', async () => {
      const res = await request(app)
        .post('/getCerts')
        .set('Accept', 'application/json')
        .send({
          param_c: 'AR',
          param_o: 'T', // Too short
          param_cn: 'Test.CN',
          param_snumber: '20301234563'
        });

      expect(res.status).toBe(400);
      expect(res.body).toHaveProperty('error');
    });

    it('should reject request with short CN', async () => {
      const res = await request(app)
        .post('/getCerts')
        .set('Accept', 'application/json')
        .send({
          param_c: 'AR',
          param_o: 'Test Org',
          param_cn: 'T', // Too short
          param_snumber: '20301234563'
        });

      expect(res.status).toBe(400);
      expect(res.body).toHaveProperty('error');
    });

    it('should reject request with invalid CUIT length', async () => {
      const res = await request(app)
        .post('/getCerts')
        .set('Accept', 'application/json')
        .send({
          param_c: 'AR',
          param_o: 'Test Org',
          param_cn: 'Test.CN',
          param_snumber: '123' // Too short
        });

      expect(res.status).toBe(400);
      expect(res.body).toHaveProperty('error');
    });

    it('should return validation errors array', async () => {
      const res = await request(app)
        .post('/getCerts')
        .set('Accept', 'application/json')
        .send({
          param_c: 'A',
          param_o: 'T',
          param_cn: 'X',
          param_snumber: '123'
        });

      expect(res.status).toBe(400);
      expect(res.body).toHaveProperty('error');
      expect(res.body.error).toHaveProperty('message');
      expect(res.body.errors.map((e) => e.param).sort()).toEqual(
        ['param_c', 'param_cn', 'param_o', 'param_snumber']
      );
      res.body.errors.forEach((e) => expect(typeof e.msg).toBe('string'));
    });
  });

  describe('POST /getP12 - Validation', () => {
    it('should reject request with short username', async () => {
      const res = await request(app)
        .post('/getP12')
        .set('Accept', 'application/json')
        .field('userp12', 'ab') // Too short
        .field('passp12', 'StrongPass123!');

      expect(res.status).toBe(400);
      expect(res.body).toHaveProperty('error');
    });

    it('should reject request with short password', async () => {
      const res = await request(app)
        .post('/getP12')
        .set('Accept', 'application/json')
        .field('userp12', 'testuser')
        .field('passp12', '12345'); // Too short

      expect(res.status).toBe(400);
      expect(res.body).toHaveProperty('error');
    });

    it('should reject request with missing username', async () => {
      const res = await request(app)
        .post('/getP12')
        .set('Accept', 'application/json')
        .field('passp12', 'StrongPass123!');

      expect(res.status).toBe(400);
      expect(res.body).toHaveProperty('error');
    });

    it('should reject request with missing password', async () => {
      const res = await request(app)
        .post('/getP12')
        .set('Accept', 'application/json')
        .field('userp12', 'testuser');

      expect(res.status).toBe(400);
      expect(res.body).toHaveProperty('error');
    });

    it('should trim whitespace from username', async () => {
      const res = await request(app)
        .post('/getP12')
        .set('Accept', 'application/json')
        .field('userp12', '  testuser  ')
        .field('passp12', 'StrongPass123!');

      // Should pass validation (trimmed) but fail on missing files
      expect(res.status).toBe(400);
      expect(res.body.error.message).toContain('archivos');
    });
  });

  describe('Rate limiting', () => {
    it('should apply rate limiting to /getCerts', async () => {
      // Make multiple rapid requests
      const requests = Array(10).fill().map(() => 
        request(app)
          .post('/getCerts')
          .send({
            param_c: 'AR',
            param_o: 'Test Org',
            param_cn: 'Test.CN',
            param_snumber: '20301234563'
          })
      );

      const responses = await Promise.all(requests);
      
      // All should complete (rate limit is high in test environment)
      responses.forEach(res => {
        expect([200, 429]).toContain(res.status);
      });
      expect(responses[0].headers).toHaveProperty('ratelimit-limit');
    });
  });

  describe('404 handler', () => {
    it('should return 404 for non-existent routes', async () => {
      const res = await request(app).get('/non-existent-route');
      
      expect(res.status).toBe(404);
    });

    it('should return 404 for invalid POST endpoints', async () => {
      const res = await request(app).post('/invalid-endpoint');
      
      expect(res.status).toBe(404);
    });
  });
});
