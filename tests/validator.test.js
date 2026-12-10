const validator = require('../utils/validator');

describe('Validator utility', () => {
  describe('validateCuit', () => {
    it('should validate valid CUIT', () => {
      expect(validator.validateCuit('20123456786')).toBe(true);
      expect(validator.validateCuit('20-12345678-6')).toBe(true);
      expect(validator.validateCuit('27123456780')).toBe(true);
    });

    it('should reject invalid CUIT length', () => {
      expect(validator.validateCuit('123')).toBe(false);
      expect(validator.validateCuit('123456789012')).toBe(false);
    });

    it('should reject CUIT with invalid checksum', () => {
      expect(validator.validateCuit('20309999996')).toBe(false);
      expect(validator.validateCuit('12345678901')).toBe(false);
    });

    it('should reject non-numeric CUIT', () => {
      expect(validator.validateCuit('2030999999a')).toBe(false);
      expect(validator.validateCuit('abcdefghijk')).toBe(false);
    });

    it('should reject CUIT whose check digit computes to 10', () => {
      // 20-00000001-?: 11 - (suma % 11) = 10, no existe dígito válido (antes se aceptaba con 9)
      expect(validator.validateCuit('20000000019')).toBe(false);
    });

    it('should reject empty or null CUIT', () => {
      expect(validator.validateCuit('')).toBe(false);
      expect(validator.validateCuit(null)).toBe(false);
      expect(validator.validateCuit(undefined)).toBe(false);
    });
  });

  describe('normalizeCuit', () => {
    it('should remove dashes and spaces', () => {
      expect(validator.normalizeCuit('20-30123456-3')).toBe('20301234563');
      expect(validator.normalizeCuit(' 20 30123456 3 ')).toBe('20301234563');
    });

    it('should handle null and undefined', () => {
      expect(validator.normalizeCuit(null)).toBe('');
      expect(validator.normalizeCuit(undefined)).toBe('');
    });
  });

  describe('sanitizeInput', () => {
    it('should remove HTML tags', () => {
      expect(validator.sanitizeInput('Test<script>alert(1)</script>')).toBe('Testscriptalert(1)/script');
      expect(validator.sanitizeInput('<div>Hello</div>')).toBe('divHello/div');
    });

    it('should remove javascript: protocol', () => {
      expect(validator.sanitizeInput('javascript:alert(1)')).toBe('alert(1)');
      expect(validator.sanitizeInput('JAVASCRIPT:alert(1)')).toBe('alert(1)');
    });

    it('should trim whitespace', () => {
      expect(validator.sanitizeInput('  Hello  ')).toBe('Hello');
      expect(validator.sanitizeInput('\n\tTest\n\t')).toBe('Test');
    });

    it('should handle empty or null input', () => {
      expect(validator.sanitizeInput('')).toBe('');
      expect(validator.sanitizeInput(null)).toBe('');
      expect(validator.sanitizeInput(undefined)).toBe('');
    });

    it('should convert non-string input to string', () => {
      expect(validator.sanitizeInput(123)).toBe('123');
      expect(validator.sanitizeInput(true)).toBe('true');
    });
  });

  describe('validateOrg', () => {
    it('should validate valid organization names', () => {
      expect(validator.validateOrg('Mi Empresa')).toBe(true);
      expect(validator.validateOrg('Company-Name_123')).toBe(true);
      expect(validator.validateOrg('ABC & Co.')).toBe(true);
    });

    it('should accept accents and ñ', () => {
      expect(validator.validateOrg('Año Ñandú S.R.L.')).toBe(true);
      expect(validator.validateOrg('Panadería Pérez, Hnos.')).toBe(true);
    });

    it('should reject too short organization names', () => {
      expect(validator.validateOrg('A')).toBe(false);
      expect(validator.validateOrg('x')).toBe(false);
    });

    it('should reject too long organization names', () => {
      expect(validator.validateOrg('A'.repeat(64))).toBe(true);
      expect(validator.validateOrg('A'.repeat(65))).toBe(false);
    });

    it('should reject organization with invalid characters', () => {
      expect(validator.validateOrg('Invalid<Tag>')).toBe(false);
      expect(validator.validateOrg('Bad@Org')).toBe(false);
      expect(validator.validateOrg('Test#Org')).toBe(false);
    });

    it('should reject empty or null organization', () => {
      expect(validator.validateOrg('')).toBe(false);
      expect(validator.validateOrg(null)).toBe(false);
      expect(validator.validateOrg(undefined)).toBe(false);
    });
  });

  describe('validateCN', () => {
    it('should validate valid common names', () => {
      expect(validator.validateCN('Test.CN')).toBe(true);
      expect(validator.validateCN('My-Common_Name')).toBe(true);
      expect(validator.validateCN('CN123')).toBe(true);
      expect(validator.validateCN('Facturación')).toBe(true);
    });

    it('should reject too short CN', () => {
      expect(validator.validateCN('x')).toBe(false);
      expect(validator.validateCN('a')).toBe(false);
    });

    it('should reject too long CN', () => {
      const longCN = 'A'.repeat(65);
      expect(validator.validateCN(longCN)).toBe(false);
    });

    it('should reject CN with invalid characters', () => {
      expect(validator.validateCN('Invalid<Script>')).toBe(false);
      expect(validator.validateCN('Bad@CN')).toBe(false);
      expect(validator.validateCN('Test#CN')).toBe(false);
    });

    it('should reject empty or null CN', () => {
      expect(validator.validateCN('')).toBe(false);
      expect(validator.validateCN(null)).toBe(false);
      expect(validator.validateCN(undefined)).toBe(false);
    });
  });
});
