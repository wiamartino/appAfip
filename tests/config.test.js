const config = require('../config/config');

describe('Configuration', () => {
  describe('Server configuration', () => {
    it('should have server port configuration', () => {
      expect(config.server).toBeDefined();
      expect(config.server.port).toBeDefined();
      expect(typeof config.server.port).toBe('number');
    });

    it('should have environment configuration', () => {
      expect(config.server.env).toBeDefined();
      expect(typeof config.server.env).toBe('string');
    });

    it('should default to port 3000', () => {
      // Assuming PORT env var is not set in test environment
      if (!process.env.PORT) {
        expect(config.server.port).toBe(3000);
      }
    });

    it('should default to development environment', () => {
      // Assuming NODE_ENV is not set or is 'test' in test environment
      if (!process.env.NODE_ENV || process.env.NODE_ENV === 'test') {
        expect(['development', 'test']).toContain(config.server.env);
      }
    });
  });

  describe('Certificates configuration', () => {
    it('should have certificate settings', () => {
      expect(config.certificates).toBeDefined();
    });

    it('should have keySize configuration', () => {
      expect(config.certificates.keySize).toBeDefined();
      expect(typeof config.certificates.keySize).toBe('number');
      expect(config.certificates.keySize).toBe(2048);
    });

    it('should have algorithm configuration', () => {
      expect(config.certificates.algorithm).toBeDefined();
      expect(typeof config.certificates.algorithm).toBe('string');
      expect(config.certificates.algorithm).toBe('3des');
    });
  });

  describe('Files configuration', () => {
    it('should have files settings', () => {
      expect(config.files).toBeDefined();
    });

    it('should have private key filename', () => {
      expect(config.files.privateKeyName).toBeDefined();
      expect(typeof config.files.privateKeyName).toBe('string');
      expect(config.files.privateKeyName).toBe('privada.key');
    });

    it('should have CSR filename', () => {
      expect(config.files.csrName).toBeDefined();
      expect(typeof config.files.csrName).toBe('string');
      expect(config.files.csrName).toBe('certificado.csr');
    });
  });

  describe('Configuration structure', () => {
    it('should export an object', () => {
      expect(typeof config).toBe('object');
      expect(config).not.toBeNull();
    });

    it('should have all required top-level keys', () => {
      const requiredKeys = ['server', 'certificates', 'files'];
      requiredKeys.forEach(key => {
        expect(config).toHaveProperty(key);
      });
    });

    it('should not have unexpected top-level keys', () => {
      const expectedKeys = ['server', 'certificates', 'files'];
      const actualKeys = Object.keys(config);
      
      actualKeys.forEach(key => {
        expect(expectedKeys).toContain(key);
      });
    });
  });
});
