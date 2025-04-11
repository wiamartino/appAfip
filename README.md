# AppAfip - Generador de Certificados Digitales

## Descripción
AppAfip es una aplicación web para generar y administrar certificados digitales para interactuar con servicios de AFIP (Administración Federal de Ingresos Públicos) en Argentina. La aplicación permite:

1. **Generar claves privadas y CSR (Certificate Signing Request)**: Crea una solicitud de firma de certificado que posteriormente puede enviarse a la AFIP para obtener un certificado digital oficial.
2. **Generar archivos P12**: Permite crear un archivo P12 (PKCS#12) a partir de una clave privada y un certificado CRT, que puede utilizarse para la autenticación en servicios web de AFIP.

## Instalación

### Requisitos previos
- Node.js (v14 o superior)
- npm (v6 o superior)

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
   - **O**: Nombre de la organización
   - **CN**: Nombre común
   - **serialNumber / CUIT**: Número de CUIT

2. Haz clic en "Generar" y se descargará un archivo ZIP con:
   - `privada.key`: Clave privada
   - `certificado.csr`: Solicitud de firma de certificado

### Generar archivo P12

1. Completa el formulario "Generar P12" con los siguientes datos:
   - **Usuario**: Nombre amigable para el certificado
   - **Password**: Contraseña para proteger el archivo P12
   - **Privada**: Selecciona tu archivo de clave privada (.key)
   - **Archivo CRT**: Selecciona tu archivo de certificado (.crt)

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
│   └── stylesheets/
│       └── style.css     # Estilos CSS
├── routes/
│   ├── index.js          # Rutas principales
│   └── users.js          # Rutas de usuarios (no implementado)
├── utils/
│   └── validator.js      # Utilidades de validación
├── views/
│   ├── error.ejs         # Vista de error
│   └── index.ejs         # Vista principal
├── app.js                # Configuración de la aplicación
├── package.json          # Dependencias y configuración del proyecto
└── README.md             # Este archivo
```

## Seguridad

- La aplicación implementa validación de entrada para prevenir ataques de inyección
- Las claves privadas se generan con RSA de 2048 bits
- Los archivos P12 se protegen con contraseña proporcionada por el usuario
- La aplicación no almacena ningún dato sensible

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
