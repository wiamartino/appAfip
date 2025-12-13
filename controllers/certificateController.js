const forge = require('node-forge');
const archiver = require('archiver');
const config = require('../config/config');
const validator = require('../utils/validator');

/**
 * Genera una clave privada y un CSR (Certificate Signing Request)
 */
exports.generateCerts = (req, res, next) => {
  try {
    // Validar y sanitizar datos de entrada
    const countryCode = validator.sanitizeInput(req.body.param_c);
    const organization = validator.sanitizeInput(req.body.param_o);
    const commonName = validator.sanitizeInput(req.body.param_cn);
    const serialNumber = validator.sanitizeInput(req.body.param_snumber);

    // Verificar validez del CUIT
    if (!validator.validateCuit(serialNumber)) {
      const error = new Error('CUIT inválido');
      error.status = 400;
      return next(error);
    }

    // Verificar validez de organización
    if (!validator.validateOrg(organization)) {
      const error = new Error('Organización inválida');
      error.status = 400;
      return next(error);
    }

    // Verificar validez del CN
    if (!validator.validateCN(commonName)) {
      const error = new Error('Common Name inválido');
      error.status = 400;
      return next(error);
    }

    const keys = forge.pki.rsa.generateKeyPair(config.certificates.keySize);
    const csr = forge.pki.createCertificationRequest();
    const cuit = 'CUIT ' + serialNumber;

    csr.publicKey = keys.publicKey;

    csr.setSubject([
      { name: 'countryName', value: countryCode, type: 'countryName' },
      { name: 'organizationName', value: organization, type: 'organizationName' },
      { name: 'commonName', value: commonName, type: 'commonName' },
      { name: 'serialName', value: cuit, type: 'serialName' }
    ]);

    csr.sign(keys.privateKey);

    const pem = forge.pki.certificationRequestToPem(csr);
    const privadapem = forge.pki.privateKeyToPem(keys.privateKey);

    const archive = archiver('zip');

    archive.on('error', (err) => {
      console.error('An error occurred while creating the archive:', err);
      return next(err);
    });

    archive.on('end', () => {
      console.log('Archive wrote %d bytes', archive.pointer());
    });

    const nombreZip = `certificados - ${organization}.zip`;

    res.attachment(nombreZip);
    archive.pipe(res);
    archive.append(privadapem, { name: config.files.privateKeyName });
    archive.append(pem, { name: config.files.csrName });
    archive.finalize();
  } catch (error) {
    console.error('An error occurred:', error);
    next(error);
  }
};

/**
 * Genera un archivo P12 a partir de una clave privada y un certificado
 */
exports.generateP12 = (req, res, next) => {
  try {
    // Validar y sanitizar datos de entrada
    const username = validator.sanitizeInput(req.body.userp12);
    const password = req.body.passp12; // No sanitizamos la contraseña para no afectar su complejidad

    // Validar que se proporcionen los archivos necesarios
    if (!req.files || !req.files.privada || !req.files.certCRT) {
      const error = new Error('Faltan archivos requeridos');
      error.status = 400;
      return next(error);
    }

    // Validar tipo MIME y tamaño
    const allowedPrivMime = ['application/x-pem-file', 'text/plain', 'application/octet-stream'];
    const allowedCertMime = ['application/x-pem-file', 'text/plain', 'application/octet-stream'];
    const maxFileSize = 2 * 1024 * 1024; // 2MB por archivo

    const privadaFile = req.files.privada;
    const certFile = req.files.certCRT;

    if (!allowedPrivMime.includes(privadaFile.mimetype) || !allowedCertMime.includes(certFile.mimetype)) {
      const error = new Error('Tipo de archivo no permitido');
      error.status = 400;
      return next(error);
    }

    if (privadaFile.size > maxFileSize || certFile.size > maxFileSize) {
      const error = new Error('El archivo excede el tamaño máximo permitido');
      error.status = 413;
      return next(error);
    }

    // Validar el formato de los archivos
    let privateKey, cert;
    
    try {
      privateKey = forge.pki.privateKeyFromPem(privadaFile.data.toString());
      cert = forge.pki.certificateFromPem(certFile.data.toString());
    } catch (e) {
      const error = new Error('Formato de archivo inválido');
      error.status = 400;
      return next(error);
    }

    const p12Asn1 = forge.pkcs12.toPkcs12Asn1(
      privateKey, cert, password,
      { friendlyName: username, algorithm: config.certificates.algorithm }
    );

    const p12Der = forge.asn1.toDer(p12Asn1).getBytes();
    const p12b64 = forge.util.encode64(p12Der);
    const nombreArchivo = `${username}+store.p12`;
    const archivo = Buffer.from(p12b64, 'base64');

    res.setHeader('Content-type', 'application/octet-stream');
    res.setHeader('Content-Disposition', `filename=${nombreArchivo}`);
    res.send(archivo);
  } catch (error) {
    console.error('An error occurred:', error);
    next(error);
  }
};