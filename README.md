# AppAfip - Generador de Certificados Digitales

## Descripción
AppAfip es una aplicación web para generar y administrar certificados digitales para interactuar con servicios de AFIP (Administración Federal de Ingresos Públicos) en Argentina. La aplicación permite:

1. **Generar claves privadas y CSR (Certificate Signing Request)**: Crea una solicitud de firma de certificado que posteriormente puede enviarse a la AFIP para obtener un certificado digital oficial.
2. **Generar archivos P12**: Permite crear un archivo P12 (PKCS#12) a partir de una clave privada y un certificado CRT, que puede utilizarse para la autenticación en servicios web de AFIP.

## Instalación

### Requisitos previos
- Node.js (v20 o superior)
- npm (v9 o superior)

### Pasos de instalación
1. Clonar el repositorio:
   ```bash
   git clone https://github.com/username/appAfip.git
   cd appAfip
   ```

2. Instalar dependencias:
   ```bash
   npm install
   ```

3. Iniciar la aplicación:
   ```bash
   npm start
   ```

4. Acceder a la aplicación en tu navegador:
   ```
   http://localhost:3000
   ```

## Uso

### Generar claves privadas y CSR

1. Completa el formulario "Generar privada y CSR" con los siguientes datos:
   - **C**: País (predeterminado: AR)
   - **O**: Nombre de la organización (2 a 64 caracteres; admite acentos y ñ)
   - **CN**: Nombre común (2 a 64 caracteres)
   - **serialNumber / CUIT**: Número de CUIT (11 dígitos, con o sin guiones; se valida el dígito verificador)

2. Haz clic en "Generar" y se descargará un archivo ZIP con:
   - `privada.key`: Clave privada
   - `certificado.csr`: Solicitud de firma de certificado

### Generar archivo P12

1. Completa el formulario "Generar P12" con los siguientes datos:
   - **Usuario**: Nombre amigable para el certificado
   - **Password**: Contraseña para proteger el archivo P12
   - **Privada**: Selecciona tu archivo de clave privada en formato PEM (.key o .pem)
   - **Archivo CRT**: Selecciona el certificado emitido por AFIP en formato PEM (.crt, .cer o .pem)

   La clave privada debe corresponder al certificado; si no, se informa el error.

2. Haz clic en "Generar" y se descargará el archivo P12 (`username+store.p12`).

## Estructura del proyecto

```
appAfip/
├── bin/
│   └── www               # Script de inicio del servidor
├── config/
│   └── config.js         # Configuración centralizada
├── controllers/
│   └── certificateController.js # Controlador de certificados
├── middlewares/
│   └── errorHandler.js   # Middleware de manejo de errores
├── public/               # Archivos estáticos
│   ├── images/
│   │   └── background.jpg
│   ├── scripts/
│   │   └── app.js        # Validación y envío de formularios en el navegador
│   └── stylesheets/
│       └── style.css     # Estilos CSS
├── routes/
│   └── index.js          # Rutas principales
├── utils/
│   └── validator.js      # Utilidades de validación
├── views/
│   ├── error.ejs         # Vista de error
│   └── index.ejs         # Vista principal
├── tests/                # Tests (Jest + Supertest)
├── app.js                # Configuración de la aplicación
├── eslint.config.js      # Configuración de ESLint
├── package.json          # Dependencias y configuración del proyecto
└── README.md             # Este archivo
```

## Seguridad

- La aplicación implementa validación de entrada para prevenir ataques de inyección
- Las claves privadas se generan con RSA de 2048 bits
- Los archivos P12 se protegen con contraseña proporcionada por el usuario
- El CSR se firma con SHA-256 y el sujeto usa los OIDs estándar (C, O, CN, serialNumber)
- Los archivos subidos se procesan en memoria: no se escriben en disco
- La aplicación no almacena ningún dato sensible

## Configuración

Variables de entorno (ver `.env.example`):

- `PORT`: puerto del servidor (por defecto 3000)
- `NODE_ENV`: `development` o `production`. En producción no se muestran detalles de errores internos
- `TRUST_PROXY`: si la app corre detrás de un proxy inverso, cantidad de proxies (ej. `1`) para que el límite de solicitudes use la IP real del cliente

## Desarrollo

```bash
npm test
```

```bash
npm run lint
```

## Contribución

Si deseas contribuir a este proyecto, por favor:

1. Haz un fork del repositorio
2. Crea una rama para tu funcionalidad (`git checkout -b feature/amazing-feature`)
3. Realiza tus cambios y haz commit (`git commit -m 'Add some amazing feature'`)
4. Sube tus cambios (`git push origin feature/amazing-feature`)
5. Abre un Pull Request

## Contacto

Walter Iamartino - walteriamartino@gmail.com

## Licencia

Distribuido bajo la licencia MIT. Ver `LICENSE` para más información.
