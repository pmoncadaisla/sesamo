# Sésamo macOS

App nativa de escritorio en SwiftUI para macOS 13+ (universal `arm64` + `x86_64`), con extensión `SesamoAutoFill` (`ASCredentialProviderExtension`) embebida para autocompletado del sistema en Safari y apps nativas. Sustituye al antiguo wrapper Tauri y comparte `MasPasswordCore`, `Shared` y `SharedApp` con la app de iOS.

## Qué incluye

- **Multicuenta simultánea**: varias cuentas (en el mismo servidor o en servidores distintos) conectadas y desbloqueadas a la vez en RAM, con selector abajo a la izquierda, en la barra de menús y en la pantalla de desbloqueo, vista «Todas las cuentas» y migración automática desde cuenta única. Se cierra la sesión de una cuenta desde el selector, el menú Cuenta, Ajustes o la pantalla de desbloqueo: borra sus claves y su caché del Mac y revoca el dispositivo en el servidor.
- **Bóvedas compartidas y equipos**: crear equipos y bóvedas compartidas, añadir o quitar personas, cambiar su rol, y mover o copiar elementos entre bóvedas.
- **Interfaz nativa de 3 columnas** (`NavigationSplitView`): categorías (todos, favoritos, inicios de sesión, tarjetas, notas seguras, identidades, passkeys), herramientas y bóvedas personales/compartidas.
- **Acceso rápido en la barra de menús** (`MenuBarExtra`): desbloqueo, búsqueda, copia rápida de usuario/contraseña/2FA y generador con un clic.
- **CRUD completo** compatible byte a byte con `web/app.js` (conserva campos desconocidos y passkeys embebidos al editar).
- **Campos con tipo**: fichero, imagen, JSON, cuenta de servicio de GCP, credenciales de AWS y otros 21, con buscador. Al pegar algo reconocible en las notas propone guardarlo con su tipo.
- **Iconos de los sitios** en listas y fichas (favicons de Google; no se piden para IP ni nombres de red privada).
- **Inicio de sesión SSO nativo** (`ASWebAuthenticationSession` → `sesamo://auth/callback`, intercambiado por un `mpd_...` revocable vía `POST /api/devices`) cuando el servidor anuncia `native_sso: true`, además de vinculación por código QR o token pegado. Por defecto apunta a `https://opensesamo.com`.
- **Caché cifrada offline** y **desbloqueo biométrico opcional** con Touch ID (guarda la clave derivada de 32 bytes en el llavero protegido con `.biometryCurrentSet`, nunca la contraseña maestra). Nota: en compilaciones `.dmg` sin firmar con cuenta Apple Developer, macOS devuelve `-34018` para el Data Protection Keychain; la app degrada limpiamente a contraseña maestra.
- **Generador** (contraseñas y frases clave) y **auditoría de seguridad local** (débiles, repetidas, sin 2FA).
- **Claves de API** (`⌘,` › Claves de API): crea y revoca claves para la CLI, la API REST y MCP, y elige qué bóvedas abre cada una. Ver [`docs/integrations.md`](../docs/integrations.md).
- **Portapapeles temporal y oculto** (`TransientType` + `ConcealedType`, borrado automático tras 45 s si no ha cambiado) y **autobloqueo configurable**.
- **Atajos**: `⌘N` nuevo elemento, `⌘E` editar, `⌘R` sincronizar, `⌘L` bloquear, `⌘,` ajustes.

## Compilar desde código

Requiere Xcode y `xcodegen` (`brew install xcodegen`):

```bash
cd macos
xcodegen generate
open Sesamo.xcodeproj
```

Para generar el `.dmg` universal sin firmar:

```bash
./macos/scripts/build-dmg.sh v0.18.0
# deja dist/Sesamo-v0.18.0-macos-universal.dmg y .app.zip
```
