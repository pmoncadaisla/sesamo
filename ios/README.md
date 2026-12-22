# Sésamo iOS / iPadOS

Cliente nativo en SwiftUI (iOS 16+) para iPhone e iPad, con extensión **AutoFill Credential Provider** (`MasPasswordAutoFill`) para autorrellenar en Safari y apps nativas. Comparte `MasPasswordCore`, `MasPassword/Shared` y `MasPassword/SharedApp` con la app nativa de macOS (`../macos`).

## Qué incluye

- **Multicuenta simultánea**: varias cuentas (mismo servidor o servidores distintos) conectadas y desbloqueadas a la vez, selector rápido en Inicio/Bóvedas/Desbloqueo, vista «Todas las cuentas», gestión en Ajustes y soporte multicuenta en la extensión AutoFill.
- **Navegación en 5 pestañas**: Inicio (búsqueda global, filtros por categoría y acciones rápidas), Bóvedas (personales y compartidas, creación de bóveda), Generador (contraseñas y frases clave), Seguridad (auditoría local de débiles, repetidas y sin 2FA) y Ajustes.
- **CRUD completo** para los 4 tipos de elemento (`login`, `card`, `note`, `identity`), campos personalizados, etiquetas, favoritos y TOTP en vivo (`Base32` y `otpauth://`). Preserva campos desconocidos y passkeys embebidos al editar.
- **Inicio de sesión**: SSO nativo (`ASWebAuthenticationSession` → `sesamo://auth/callback`, cuando el servidor anuncia `native_sso: true`), escáner QR (`AVFoundation`) o pegado de código/token `mpd_...`. Servidor por defecto: `https://opensesamo.com`.
- **Desbloqueo biométrico opcional (Face ID / Touch ID)**: guarda la clave derivada de 32 bytes en el llavero compartido con `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` y `.biometryCurrentSet` (se invalida si se añade otra biometría). Permite desbloquear al instante tanto la app como la extensión AutoFill. Si se deja desactivado, ninguna clave sale de RAM. La contraseña maestra nunca se almacena.
- **Caché cifrada offline** en el App Group `group.com.maspassword.shared` (solo texto cifrado).
- **Claves de API** (Ajustes › Claves de API): crea y revoca claves para la CLI, la API REST y MCP, y elige qué bóvedas abre cada una. Ver [`docs/integrations.md`](../docs/integrations.md).
- **Autocopia de código 2FA** al autorrellenar y portapapeles local con caducidad automática (45 s).

## Compilar (requiere Mac)

```bash
brew install xcodegen
cd ios
xcodegen generate
open MasPassword.xcodeproj
```

Para firmar en dispositivo real, indica tu `DEVELOPMENT_TEAM` en `ios/project.yml` (o en Xcode) y habilita el App Group `group.com.maspassword.shared` y Keychain Sharing `$(AppIdentifierPrefix)com.maspassword.shared` en `com.maspassword.ios` y `com.maspassword.ios.autofill`.

## Tests del núcleo

```bash
cd ios/MasPasswordCore && swift test
```
