const crypto = require('crypto');
const { promisify } = require('util');
const path = require('path');
const forge = require('node-forge');
const AdmZip = require('adm-zip');
const config = require('../config/config');
const validator = require('../utils/validator');

const generateKeyPair = promisify(crypto.generateKeyPair);

const ALLOWED_KEY_EXTENSIONS = ['.key', '.pem'];
const ALLOWED_CERT_EXTENSIONS = ['.crt', '.pem', '.cer'];

function badRequest(message, status = 400) {
  const error = new Error(message);
  error.status = status;
  return error;
}

// OIDs de los atributos del sujeto X.509. Se indican explícitamente en `type`
// (antes se pasaba el nombre en `type` y forge lo codificaba como OID 0.0;
// además el nombre de serialNumber cambia entre versiones de node-forge).
const OID = {
  countryName: '2.5.4.6',
  organizationName: '2.5.4.10',
  commonName: '2.5.4.3',
  serialNumber: '2.5.4.5'
};

/**
 * Atributo de texto libre codificado como UTF8String (admite acentos y ñ).
 */
function utf8Attribute(type, value) {
  return {
    type,
    value, // node-forge codifica a UTF-8 al serializar
    valueTagClass: forge.asn1.Type.UTF8
  };
}

/**
 * Genera una clave privada y un CSR (Certificate Signing Request)
 */
exports.generateCerts = async (req, res, next) => {
  try {
    // Validar y sanitizar datos de entrada
    const countryCode = validator.sanitizeInput(req.body.param_c).toUpperCase();
    const organization = validator.sanitizeInput(req.body.param_o);
    const commonName = validator.sanitizeInput(req.body.param_cn);
    const serialNumber = validator.normalizeCuit(validator.sanitizeInput(req.body.param_snumber));

    if (!/^[A-Z]{2}$/.test(countryCode)) {
      return next(badRequest('Código de país inválido'));
    }

    if (!validator.validateCuit(serialNumber)) {
      return next(badRequest('CUIT inválido'));
    }

    if (!validator.validateOrg(organization)) {
      return next(badRequest('Organización inválida'));
    }

    if (!validator.validateCN(commonName)) {
      return next(badRequest('Common Name inválido'));
    }

    // Generación asíncrona (nativa de Node) para no bloquear el event loop
    const { privateKey: privatePem } = await generateKeyPair('rsa', {
      modulusLength: config.certificates.keySize,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs1', format: 'pem' }
    });

    const privateKey = forge.pki.privateKeyFromPem(privatePem);
    const publicKey = forge.pki.setRsaPublicKey(privateKey.n, privateKey.e);

    const csr = forge.pki.createCertificationRequest();
    csr.publicKey = publicKey;
    csr.setSubject([
      { type: OID.countryName, value: countryCode },
      utf8Attribute(OID.organizationName, organization),
      utf8Attribute(OID.commonName, commonName),
      { type: OID.serialNumber, value: `CUIT ${serialNumber}` }
    ]);
    csr.sign(privateKey, forge.md.sha256.create());

    const csrPem = forge.pki.certificationRequestToPem(csr);

    // El zip se arma en memoria (son dos archivos chicos): si algo falla,
    // todavía no se enviaron encabezados y el error se responde normalmente.
    const zip = new AdmZip();
    zip.addFile(config.files.privateKeyName, Buffer.from(privatePem));
    zip.addFile(config.files.csrName, Buffer.from(csrPem));
    const zipBuffer = zip.toBuffer();

    res.attachment(`certificados - ${organization}.zip`);
    res.type('application/zip');
    return res.send(zipBuffer);
  } catch (error) {
    console.error('An error occurred:', error);
    return next(error);
  }
};

function hasExtension(file, allowed) {
  const ext = path.extname(file.name || '').toLowerCase();
  return allowed.includes(ext);
}

function sameRsaKey(privateKey, publicKey) {
  return Boolean(publicKey && publicKey.n && publicKey.e) &&
    privateKey.n.equals(publicKey.n) &&
    privateKey.e.equals(publicKey.e);
}

/**
 * Genera un archivo P12 a partir de una clave privada y un certificado
 */
exports.generateP12 = (req, res, next) => {
  try {
    // Validar y sanitizar datos de entrada
    const username = validator.sanitizeInput(req.body.userp12);
    const password = req.body.passp12; // No sanitizamos la contraseña para no afectar su complejidad

    // Validar que se proporcionen los archivos necesarios (uno de cada uno)
    if (!req.files || !req.files.privada || !req.files.certCRT) {
      return next(badRequest('Faltan archivos requeridos'));
    }

    const privadaFile = req.files.privada;
    const certFile = req.files.certCRT;

    if (Array.isArray(privadaFile) || Array.isArray(certFile)) {
      return next(badRequest('Debe enviar un solo archivo por campo'));
    }

    // El tipo MIME que envía el navegador no es confiable para .key/.crt
    // (p. ej. application/x-x509-ca-cert o el de Keynote en macOS):
    // se valida la extensión y, sobre todo, el contenido.
    if (!hasExtension(privadaFile, ALLOWED_KEY_EXTENSIONS) || !hasExtension(certFile, ALLOWED_CERT_EXTENSIONS)) {
      return next(badRequest('Tipo de archivo no permitido'));
    }

    const maxFileSize = config.files.maxUploadSize;
    if (privadaFile.size > maxFileSize || certFile.size > maxFileSize) {
      return next(badRequest('El archivo excede el tamaño máximo permitido', 413));
    }

    let privateKey, cert;
    try {
      privateKey = forge.pki.privateKeyFromPem(privadaFile.data.toString('utf8'));
      cert = forge.pki.certificateFromPem(certFile.data.toString('utf8'));
    } catch (_e) {
      return next(badRequest('Formato de archivo inválido'));
    }

    if (!privateKey || !sameRsaKey(privateKey, cert.publicKey)) {
      return next(badRequest('La clave privada no corresponde al certificado'));
    }

    const p12Asn1 = forge.pkcs12.toPkcs12Asn1(
      privateKey, cert, password,
      { friendlyName: username, algorithm: config.certificates.algorithm }
    );

    const p12Der = forge.asn1.toDer(p12Asn1).getBytes();
    const archivo = Buffer.from(p12Der, 'binary');

    res.attachment(`${username}+store.p12`);
    res.type('application/x-pkcs12');
    return res.send(archivo);
  } catch (error) {
    console.error('An error occurred:', error);
    return next(error);
  }
};
