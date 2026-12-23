# Sésamo

[![Release](https://github.com/pmoncadaisla/maspassword/actions/workflows/release.yml/badge.svg)](https://github.com/pmoncadaisla/maspassword/actions/workflows/release.yml)
[![Latest release](https://img.shields.io/github/v/release/pmoncadaisla/maspassword)](https://github.com/pmoncadaisla/maspassword/releases/latest)

Sésamo (antes MasPassword) es un gestor de contrasenas zero-knowledge con cifrado extremo a extremo. Las contrasenas se cifran en el cliente antes de enviarse al servidor, lo que garantiza que ni siquiera los administradores del sistema pueden acceder a los datos en texto plano.

## Instalacion rapida (Docker)

```bash
git clone https://github.com/pmoncadaisla/maspassword.git && cd maspassword
JWT_SECRET=$(openssl rand -hex 32) docker compose up -d
# abre http://localhost:8080
```

Levanta PostgreSQL y el servidor (imagen multi-arch amd64/arm64) con las migraciones aplicadas. App de escritorio para macOS y extension de Chrome: en [Releases](https://github.com/pmoncadaisla/maspassword/releases/latest). Detalles en [Instalacion](#instalacion).

## Caracteristicas

- **Zero-Knowledge:** el servidor nunca tiene acceso a las credenciales en texto plano.
- **Autenticacion SRP-6a:** protocolo Secure Remote Password que evita transmitir la contrasena por la red.
- **Equipos y boveda compartida:** comparte bovedas con otros usuarios mediante claves RSA cifradas por usuario.
- **PWA:** aplicacion web instalable con soporte offline via Service Worker.
- **Integraciones:** CLI, API REST y servidor MCP con claves que solo abren las bovedas elegidas. Ver [Integraciones](#integraciones-cli-rest-y-mcp).
- **Extension de navegador:** autocompletado de credenciales (Manifest V3, compatible con Chrome/Edge).
- **Versionado de items:** control de versiones para evitar conflictos en actualizaciones concurrentes.
- **Exportacion interoperable:** descarga la boveda como `.kdbx` (KeePass 4, cifrado con su propia contrasena), CSV o JSON. El descifrado y el cifrado del fichero ocurren en el navegador; el servidor solo ve texto cifrado.
- **Importacion:** desde 1Password (.csv, .1pif) y desde bases de datos KeePass (.kdbx 3.1 y 4.x, incluidas las cifradas con Argon2 — implementado en JS puro porque WebCrypto no lo trae). El fichero se descifra localmente y los items se recifran con la clave de la boveda.
- **Mover y copiar items entre bovedas:** el item se vuelve a cifrar con la clave de destino, util cuando algo personal pasa a ser del equipo.
- **Borrado de bovedas:** el propietario (o un admin del equipo) puede eliminar una boveda con confirmacion escribiendo su nombre; items, historial, claves y comparticiones caen en cascada.
- **Anti-enumeracion:** respuestas ficticias ante emails invalidos para prevenir la enumeracion de usuarios.
- **Auditoria estructurada:** cada accion relevante (logins, creacion/edicion/borrado de items y bovedas, comparticiones, exports, visualizacion de secretos) emite una linea JSON por stdout con quien/que/cuando/desde donde — solo metadatos, nunca contenido. En Cloud Run acaban en Cloud Logging listas para consultar o exportar a BigQuery.

## Instalacion

Los binarios se publican en [Releases](https://github.com/pmoncadaisla/maspassword/releases) y la imagen Docker en GHCR. GitHub Actions los genera al pushear un tag `v*` (ver `.github/workflows/release.yml`). Como el cifrado es de extremo a extremo, publicar binarios e imagenes no expone nada: el servidor solo maneja datos cifrados.

### App de escritorio (macOS)

App nativa SwiftUI (universal Apple Silicon + Intel) con acceso rápido en la barra de menús, Touch ID opcional, caché offline y extensión de autorrelleno (`SesamoAutoFill`). Ver [`macos/README.md`](macos/README.md).

1. Descarga `Sesamo-<version>-macos-universal.dmg` desde Releases.
2. Abre el `.dmg` y arrastra `Sesamo.app` a Aplicaciones.
3. El binario no va firmado con certificado de Apple Developer, así que Gatekeeper lo bloquea la primera vez: `xattr -cr /Applications/Sesamo.app`.
4. Inicia sesión con SSO o vincula con el código QR desde `https://opensesamo.com` (u otro servidor propio).

Cada release incluye `SHA256SUMS.txt` para verificar la descarga: `shasum -a 256 -c SHA256SUMS.txt --ignore-missing`.

### Apps móviles (iOS y Android)

- **iOS / iPadOS** ([`ios/README.md`](ios/README.md)): app nativa SwiftUI + extensión AutoFill compartiendo `MasPasswordCore` y `Shared` con macOS. Requiere firma con cuenta Apple Developer (`cd ios && xcodegen generate`).
- **Android** ([`android/README.md`](android/README.md)): app nativa Kotlin (Material 3) + `AutofillService` con sugerencias inline de teclado (Android 11+), `SaveInfo`, desbloqueo biométrico vinculado a Keystore y caché cifrada offline. El APK debug se publica en cada release.

### Extensión de Chrome

Ver [`extension/README.md`](extension/README.md). Autocompletado integrado en Shadow DOM cerrado (usuario/email, contraseña, OTP y tarjetas), passkeys WebAuthn, guardado/actualización, TOTP 2FA, generador y sesión persistente por device token.

1. Descarga `sesamo-extension-<version>.zip` desde Releases y descomprimelo.
2. Abre `chrome://extensions` y activa el **modo desarrollador**.
3. **Cargar extension sin empaquetar** y selecciona la carpeta descomprimida.

El mismo zip vale para subirlo al Chrome Web Store si se quiere distribuir firmada.

### Integraciones (CLI, REST y MCP)

La herramienta `sesamo` da acceso a scripts, servicios y asistentes de IA:

1. En cualquier app de Sésamo abre **Claves de API**, elige las bóvedas, el permiso y la caducidad, y copia la clave `ssk_...`. Solo se muestra una vez.
2. Descarga `sesamo-cli-<version>-<sistema>.tar.gz` desde Releases y ejecuta `sesamo login`.
3. Usa la CLI (`sesamo read sesamo://Produccion/GitHub/password`), la API REST (`sesamo serve`) o MCP (`claude mcp add sesamo -- sesamo mcp`).

`sesamo` descifra en la máquina donde se ejecuta y el servidor sigue viendo solo texto cifrado. Referencia completa y modelo de seguridad en [`docs/integrations.md`](docs/integrations.md).

### Servidor (Docker)

La imagen es multi-arch (`linux/amd64` y `linux/arm64`): sirve para un servidor Linux x86, para ARM (Raspberry Pi, Graviton) y para Docker Desktop en Mac, donde Apple Silicon usa la variante arm64 nativa.

Despliegue completo con PostgreSQL incluido, usando el `docker-compose.yml` del repo:

```bash
git clone https://github.com/pmoncadaisla/maspassword.git && cd maspassword
JWT_SECRET=$(openssl rand -hex 32) docker compose up -d
```

La app queda en `http://localhost:8080` y las migraciones se aplican solas al arrancar. Variables del compose:

| Variable | Descripcion | Por defecto |
|----------|-------------|-------------|
| `JWT_SECRET` | Secreto para firmar JWT | — (obligatoria, sin default a proposito) |
| `DB_PASSWORD` | Password de PostgreSQL | `vault_pass` (cambialo) |
| `PORT` | Puerto publicado en el host | `8080` |
| `CORS_ORIGINS` | Origenes CORS permitidos | vacio |

Con una base de datos ya existente no hace falta compose:

```bash
docker run -d --name maspassword -p 8080:8080 \
  -e DATABASE_URL='postgres://user:pass@host:5432/vault_internal?sslmode=disable' \
  -e JWT_SECRET="$(openssl rand -hex 32)" \
  ghcr.io/pmoncadaisla/maspassword:latest
```

### Notas de produccion

- **HTTPS es obligatorio** salvo en `localhost`: el cifrado del cliente usa la API Web Crypto (`crypto.subtle`), que los navegadores solo exponen en contextos seguros. Pon el contenedor detras de un reverse proxy con TLS (Caddy, nginx, Traefik).
- Rotar `JWT_SECRET` invalida las sesiones activas, pero no afecta a los datos: estan cifrados con las claves de los usuarios, no con este secreto.
- Copia de seguridad = `pg_dump` de la base de datos. Todo lo sensible ya viaja y se guarda cifrado.
- La imagen corre como usuario no-root (uid 10001).

### Despliegue en GCP (Cloud Run + Cloud SQL)

Version minima con la instancia mas barata de Cloud SQL. Cloud Run no puede tirar directamente de `ghcr.io`, asi que la imagen se copia a Artifact Registry.

```bash
PROJECT=mi-proyecto REGION=europe-southwest1
gcloud config set project $PROJECT
gcloud services enable run.googleapis.com sqladmin.googleapis.com artifactregistry.googleapis.com

# Cloud SQL minimo (PostgreSQL 15)
gcloud sql instances create maspassword-db --database-version=POSTGRES_15 \
  --tier=db-f1-micro --region=$REGION
gcloud sql databases create vault_internal --instance=maspassword-db
gcloud sql users create vault_user --instance=maspassword-db --password='CAMBIA-ESTO'

# Copiar la imagen de GHCR a Artifact Registry
gcloud artifacts repositories create maspassword --repository-format=docker --location=$REGION
gcloud auth configure-docker $REGION-docker.pkg.dev
docker pull ghcr.io/pmoncadaisla/maspassword:latest
docker tag ghcr.io/pmoncadaisla/maspassword:latest \
  $REGION-docker.pkg.dev/$PROJECT/maspassword/maspassword:latest
docker push $REGION-docker.pkg.dev/$PROJECT/maspassword/maspassword:latest

# Desplegar conectando por socket de Cloud SQL
CONN="$PROJECT:$REGION:maspassword-db"
gcloud run deploy maspassword \
  --image=$REGION-docker.pkg.dev/$PROJECT/maspassword/maspassword:latest \
  --region=$REGION \
  --add-cloudsql-instances=$CONN \
  --set-env-vars="DATABASE_URL=postgres://vault_user:CAMBIA-ESTO@/vault_internal?host=/cloudsql/$CONN&sslmode=disable,JWT_SECRET=$(openssl rand -hex 32)" \
  --allow-unauthenticated
```

Cloud Run inyecta `PORT` y el servidor lo respeta; el TLS lo pone Cloud Run, con lo que el requisito de HTTPS para Web Crypto queda cubierto. Para produccion, mejor pasar los secretos con `--set-secrets` (Secret Manager) en vez de `--set-env-vars`, y restringir el acceso: `scripts/deploy-gcp.sh` automatiza este mismo despliegue con IAP nativo de Cloud Run (sin `--allow-unauthenticated`), que limita el acceso a las cuentas Google de la organizacion.

### Publicar una release

```bash
git tag v1.1.0 && git push origin v1.1.0
```

El workflow compila el `.dmg` universal, el zip de la extension y la imagen Docker multi-arch, y crea la Release con `SHA256SUMS.txt`. En cada pull request compila todo igualmente y deja los artefactos en la ejecucion del workflow, sin publicar nada.

Nota sobre GHCR: el primer push crea el paquete como privado. Para que `docker pull` funcione sin autenticacion hay que marcarlo como publico una vez en GitHub > Packages > `maspassword` > Package settings > Change visibility.

## Arquitectura

```
maspassword/
├── cmd/
│   ├── server/          # Punto de entrada del servidor HTTP
│   └── client/          # Cliente CLI para pruebas
├── internal/
│   ├── config/          # Configuracion desde variables de entorno
│   ├── database/        # Conexion a PostgreSQL y migraciones
│   ├── models/          # Modelos de dominio
│   ├── repository/      # Capa de acceso a datos
│   ├── service/         # Logica de negocio
│   ├── handler/         # Handlers HTTP
│   ├── middleware/       # JWT, CORS, logging, errores
│   ├── router/          # Definicion de rutas
│   └── srp/             # Gestion de sesiones SRP
├── pkg/dto/             # Data Transfer Objects
├── web/                 # Frontend PWA (vanilla JS)
├── extension/           # Extension de navegador (Manifest V3)
└── scripts/             # Scripts de utilidad
```

### Stack tecnologico

| Capa | Tecnologia |
|------|-----------|
| Backend | Go 1.26, Gin |
| Base de datos | PostgreSQL, sqlx, golang-migrate |
| Autenticacion | SRP-6a, JWT |
| Frontend | HTML5, CSS3, JavaScript vanilla |
| macOS / iOS | Swift 5.9, SwiftUI, CryptoKit, CommonCrypto, AuthenticationServices (XcodeGen) |
| Android | Kotlin, Material 3, Android Keystore, AutofillService (Gradle) |
| Extension | Manifest V3 (Chrome/Edge, Shadow DOM cerrado) |

## API

### Endpoints publicos

| Metodo | Ruta | Descripcion |
|--------|------|-------------|
| POST | `/auth/signup` | Registro con verifier SRP |
| POST | `/auth/login/step1` | Handshake SRP paso 1 |
| POST | `/auth/login/step2` | Handshake SRP paso 2, devuelve JWT |

### Endpoints protegidos (JWT)

| Metodo | Ruta | Descripcion |
|--------|------|-------------|
| GET | `/api/vaults` | Listar bovedas accesibles |
| POST | `/api/vaults` | Crear boveda personal |
| DELETE | `/api/vaults/:id` | Eliminar boveda (propietario o admin del equipo) |
| GET | `/api/vaults/:id/items` | Listar items de una boveda |
| POST | `/api/vaults/:id/items` | Crear item cifrado |
| PUT | `/api/vaults/:id/items/:itemId` | Actualizar item |
| POST | `/api/vaults/:id/share` | Compartir boveda con equipo |
| POST | `/api/teams` | Crear equipo |
| GET | `/api/teams` | Listar equipos del usuario |
| POST | `/api/teams/:teamId/members` | Anadir miembro |
| POST | `/api/users/keys` | Subir par de claves RSA |
| POST | `/api/audit` | Registrar evento de auditoria observado por el cliente |
| POST | `/api/auth/reset-account` | Resetear la propia cuenta (contrasena maestra olvidada, sin clave de recuperacion) |
| GET | `/api/admin/users` | Directorio de usuarios del admin panel (solo `ADMIN_EMAILS`) |
| POST | `/api/admin/users/invite` | Invitar a alguien: crea la cuenta vacia y le envia un correo (solo `ADMIN_EMAILS`) |
| POST | `/api/admin/users/:userId/reset-request` | Enviar a una persona el enlace de reset de su cuenta (solo `ADMIN_EMAILS`) |
| GET | `/api/admin/analytics` | Recuentos de uso del admin panel (solo `ADMIN_EMAILS`) |
| GET | `/auth/reset/:token` | Publico: describe un enlace de reset (a quien resetea y quien lo pidio) |
| POST | `/auth/reset/:token/confirm` | Publico: la persona ejecuta el reset que un admin le envio por correo |

### Claves de integracion

| Metodo | Ruta | Descripcion |
|--------|------|-------------|
| GET, POST | `/api/integration-keys` | Listar y crear claves (sesion de usuario) |
| DELETE | `/api/integration-keys/:id` | Revocar una clave (sesion de usuario) |
| GET, POST | `/api/vaults/:id/rekey` | Dar clave propia a una boveda personal (sesion de usuario) |
| GET | `/api/v1/me` | Clave en uso y sus bovedas (clave de integracion) |
| GET, POST | `/api/v1/vaults/:id/items` | Leer y crear items cifrados (clave de integracion) |
| PUT, DELETE | `/api/v1/vaults/:id/items/:itemId` | Modificar y borrar items (clave de integracion) |

`/api/v1` devuelve texto cifrado. La API con secretos en claro es la de `sesamo serve`.

### Admin panel

Quien figure en `ADMIN_EMAILS` ve el boton "Admin panel" al pie del menu. Es un modo de la propia app: el menu lateral cambia a las paginas del panel con un boton para volver, y el contenido ocupa las dos columnas de la derecha. Paginas:

- **Apariencia**: tema por defecto de la instancia.
- **Acceso**: el interruptor "Solo por invitacion" (`require_invitation` en `app_settings`, tambien expuesto en `/auth/mode`). Activado, nadie consigue cuenta con solo iniciar sesion: el callback SSO, las cabeceras IAP y el signup SRP rechazan los emails que no existan ya (403 `INVITATION_REQUIRED`; el SSO muestra una pagina de error). Una cuenta solo nace por invitacion de un admin o porque alguien la anade a un equipo. Desactivado (el valor por defecto), cualquier persona que pase el SSO entra y se le crea la cuenta.
- **Usuarios**: directorio de cuentas (cifrado configurado, equipos, bovedas, passkeys y dispositivos, alta y ultima actividad), el formulario para invitar a alguien (crea la cuenta vacia y le manda un correo; el evento de auditoria es `user.invited`) y el envio del enlace de reset a quien lo necesite.
- **Analiticas**: recuentos de filas (usuarios, activos en 30 dias, elementos, bovedas, equipos, passkeys, dispositivos, enlaces) y altas y elementos creados por mes. El servidor no puede leer contenido, asi que no hay nada mas que contar.

### Reset de cuenta (contrasena maestra olvidada)

El servidor no guarda nada con lo que descifrar una boveda, asi que quien pierde la contrasena maestra y la clave de recuperacion no puede recuperar sus datos personales. El reset deja la cuenta como recien creada:

- Se eliminan las bovedas propias que nadie mas puede abrir (items, historial y enlaces incluidos).
- Se borran las vault keys del usuario (iban cifradas con la clave publica antigua), sus passkeys y se revocan sus dispositivos.
- Se vacian las credenciales SRP, el par de claves y el blob de recuperacion. Se conservan los equipos, la pertenencia a ellos y el nombre.
- Las bovedas de equipo siguen en el servidor. La proxima vez que un admin del equipo abra Sesamo, su cliente detecta al miembro sin vault key y se la vuelve a compartir cifrada con la nueva clave publica (el mismo flujo que para un miembro nuevo).

Dos entradas, y en ambas es la propia persona quien ejecuta el reset:

- Desde su sesion SSO, en la pantalla de desbloqueo ("¿Has olvidado tu contrasena maestra?"), confirmando su email. Los device tokens no pueden ejecutar el reset.
- Desde el enlace que un administrador le envia por correo desde Usuarios en el admin panel. El enlace es de un solo uso y caduca a las 24 horas; solo se guarda su hash (`account_reset_requests`), enviar otro invalida el anterior y nada cambia hasta que la persona lo abre en `/app#/reset/<token>`, teclea su email y confirma.

El usuario reseteado y los admins de sus equipos reciben un correo. En la auditoria quedan `account.reset` (autoservicio), `account.reset_requested` (el admin envia el enlace) y `account.reset_confirmed` (la persona lo ejecuta), siempre con el email del objetivo.

---

## Auditoria

Cada accion relevante emite una linea JSON por stdout:

```json
{"audit":true,"time":"2026-08-18T09:30:00Z","severity":"INFO","action":"item.create","source":"server","user_id":"<uuid>","user_email":"ana@example.com","vault_id":"<uuid>","status":201,"result":"success","ip":"1.2.3.4","user_agent":"..."}
```

- `source=server`: mutaciones registradas por middleware (logins con exito y fallidos — estos con `severity=WARNING` —, items, bovedas, equipos, comparticiones, dispositivos, passkeys). Es el rastro autoritativo: un cliente no puede saltarselo.
- `source=client`: acciones que el servidor no puede ver por el modelo zero-knowledge (revelar/copiar un secreto ya descifrado, exportar o importar una boveda). Las reporta la web via `POST /api/audit` con accion y campos validados contra listas cerradas; son telemetria de un cliente honesto, no evidencia.
- Nunca viaja contenido: solo ids (UUID), nombres de campo estables (`password`, `card_cvv`...), formato y recuentos.

En Cloud Run las lineas aparecen en Cloud Logging con los campos en `jsonPayload`:

```bash
gcloud logging read 'resource.labels.service_name="sesamo" AND jsonPayload.audit=true AND jsonPayload.action="item.secret_viewed"' \
  --project=mm-sesamo-prod --limit=20 --format='table(jsonPayload.time, jsonPayload.user_email, jsonPayload.item_id)'
```

Para analitica continua, crear un sink de Cloud Logging hacia BigQuery filtrando `jsonPayload.audit=true`.

---

## Desarrollo

### Requisitos previos

- Go >= 1.26
- PostgreSQL >= 14

### Configuracion de la base de datos

```bash
bash scripts/setup-db.sh
```

Esto crea el usuario `vault_user`, la base de datos `vault_internal` y la extension `uuid-ossp`.

### Variables de entorno

Copia `.env.example` y ajusta los valores:

```bash
cp .env.example .env
```

| Variable | Descripcion | Valor por defecto |
|----------|-------------|-------------------|
| `DATABASE_URL` | Cadena de conexion PostgreSQL | `postgres://vault_user:vault_pass@localhost:5432/vault_internal?sslmode=disable` |
| `JWT_SECRET` | Secreto para firmar tokens JWT | — (obligatorio) |
| `SERVER_PORT` | Puerto del servidor HTTP | `8080` |
| `CORS_ORIGINS` | Origenes permitidos para CORS | `http://localhost:3000` |
| `SRP_BITS` | Tamano de clave SRP | `2048` |
| `REDIRECT_ALL_TO` | Retira el despliegue: redirige (301) toda peticion a este origen, sin tocar la base de datos | — (desactivado) |
| `HOSTED_API` | `true`: sirve la API REST y el MCP con las bovedas descifradas en `/v1` y `/mcp`. El servidor recibe la clave de API completa y descifra en memoria mientras responde. Ver `docs/integrations.md` | `false` |

### Compilar y ejecutar

```bash
# Compilar el servidor
go build -o maspassword ./cmd/server

# Ejecutar (aplica migraciones automaticamente)
./maspassword
```

El servidor arranca en `http://localhost:8080` y sirve la PWA en la raiz.

### Cliente de pruebas

Cliente minimo para probar el servidor en desarrollo. Para uso real esta la [CLI `sesamo`](#integraciones-cli-rest-y-mcp).

```bash
go build -o client ./cmd/client

./client signup user@example.com password
./client login user@example.com password
./client vaults <token> list
./client vaults <token> create "Mi boveda"
./client items <token> <vault_id> list
```

### Tests

```bash
go test ./...
```

### Extension de navegador

1. Abre `chrome://extensions` en Chrome/Edge.
2. Activa el **modo desarrollador**.
3. Haz clic en **Cargar extension sin empaquetar** y selecciona la carpeta `extension/`.
