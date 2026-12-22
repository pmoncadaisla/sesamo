# Sésamo — Extensión de Chrome / Edge (MV3)

Extensión de navegador Manifest V3 con autocompletado integrado, passkeys (WebAuthn), guardado/actualización de credenciales, TOTP 2FA, tarjetas y generador.

## Qué incluye

- **Multicuenta simultánea**: varias cuentas (mismo servidor o distintos) vinculadas y desbloqueadas a la vez, selector en la cabecera del popup con vista «Todas las cuentas», gestión en Ajustes y autocompletado/badge/passkeys buscando en todas las cuentas abiertas (mostrando el email de la cuenta en el desplegable).
- **Servidor por defecto**: `https://opensesamo.com` (configurable; migra automáticamente la URL antigua de Cloud Run).
- **Autocompletado integrado sin tocar el DOM de la página**: todos los iconos, desplegables, banner de guardado y modales de passkey viven dentro de un **Shadow DOM cerrado** posicionado por coordenadas (`position: fixed`), sin envolver `<input>` en `<div>` (evita romper React/Vue/flex).
- **Detección en usuario/email, contraseña, `new-password`, OTP y tarjeta**, incluyendo flujos en dos pasos (email primero, contraseña después), Shadow DOM abierto e `iframes` (`all_frames: true`). Navegación por teclado (`↑`/`↓`/`Enter`/`Esc`).
- **Mínima exposición de secretos**: los listados al content script solo envían metadatos; la contraseña o tarjeta se solicita bajo demanda únicamente tras el clic del usuario y verificando siempre `sender.url` (nunca `msg.url`).
- **Sesión persistente revocable**: tras iniciar sesión por SSO o SRP, crea un device token `mpd_...` vía `POST /api/devices` y mantiene caché cifrada offline en `chrome.storage.local` (las claves derivadas y descifradas solo viven en memoria / `chrome.storage.session`). Soporta **Bloquear** (mantiene cuenta vinculada) y **Desvincular** (revoca el token en servidor).
- **Autobloqueo** (`chrome.alarms`), **badge** con el contador de credenciales del sitio activo, **atajos** (`Ctrl+Shift+L` / `⌘+Shift+L` para rellenar, `Ctrl+Shift+Y` / `⌘+Shift+Y` para abrir), **menú contextual**, **autocopia de código 2FA** al rellenar y **lista de sitios donde nunca guardar**.
- **Claves de API** (Ajustes › Claves de API): crea y revoca claves para la CLI, la API REST y MCP, y elige qué bóvedas abre cada una. Ver [`docs/integrations.md`](../docs/integrations.md).
- **CRUD completo** desde el popup (logins, tarjetas, notas, identidades) y **generador** de contraseñas y frases clave.

## Instalar y probar

1. Abre `chrome://extensions`, activa el modo desarrollador y pulsa **Cargar descomprimida** seleccionando `extension/`.
2. Tests unitarios (Node 22+):

```bash
cd extension && node --test ./*.test.mjs
```
