# Sésamo Android

Cliente nativo en Kotlin (Material 3, API 26+) con **AutofillService** del sistema.

## Qué incluye

- **Multicuenta simultánea**: varias cuentas (mismo servidor o servidores distintos) conectadas y desbloqueadas a la vez, selector en la barra superior, pantalla de desbloqueo, Ajustes y `AutofillService` (con búsqueda agregada en todas las cuentas desbloqueadas y clave biométrica independiente por cuenta).
- **5 pestañas** (`BottomNavigationView`): Bóveda (búsqueda, chips por categoría, filtro por bóveda, pull-to-refresh), Bóvedas (personales y compartidas + crear bóveda personal), Generador (contraseñas y frases clave), Seguridad (auditoría local de débiles, repetidas y sin 2FA) y Ajustes.
- **CRUD completo** para `login`, `card`, `note` e `identity`, preservando campos desconocidos y passkeys embebidos al editar.
- **Inicio de sesión**: SSO directo con Chrome Custom Tabs (`sesamo://auth/callback`, cuando el servidor anuncia `native_sso: true`), escáner QR (ZXing, sin Play Services) o pegado de código/token `mpd_...`. Servidor por defecto: `https://opensesamo.com`.
- **Desbloqueo biométrico real**: clave AES-256-GCM en `AndroidKeyStore` (`setUserAuthenticationRequired(true)`, `setInvalidatedByBiometricEnrollment(true)`, `AUTH_BIOMETRIC_STRONG`) que envuelve la clave derivada de 32 bytes mediante `BiometricPrompt.CryptoObject`. Funciona tanto en la app como en `AutofillAuthActivity`. La contraseña maestra nunca se guarda.
- **Caché cifrada offline** (`filesDir/vault-cache.json`, solo blobs cifrados).
- **AutofillService avanzado**:
  - Sugerencias inline en el teclado (Android 11+ / API 30+, `android:supportsInlineSuggestions="true"`) y menú desplegable clásico como respaldo.
  - Emparejamiento estricto por dominio registrable (eTLD+1) para logins, selector manual para apps nativas y soporte para tarjetas.
  - `SaveInfo` + `onSaveRequest` para guardar o actualizar contraseñas enviadas desde otras apps/navegadores.
  - Autocopia de código 2FA (marcado `EXTRA_IS_SENSITIVE`, limpieza a los 45 s).
- **Claves de API** (Ajustes › Claves de API): crea y revoca claves para la CLI, la API REST y MCP, y elige qué bóvedas abre cada una. Ver [`docs/integrations.md`](../docs/integrations.md).
- **Localización**: español (`values-es`) e inglés (`values`).

## Compilar y probar

Requisitos: JDK 17/21, Android SDK (`compileSdk 36`, `targetSdk 35`, `minSdk 26`) y Gradle 8.11.1 (`gradle-wrapper.jar` no se commitea).

```bash
cd android
gradle wrapper --gradle-version 8.11.1
./gradlew :core:test
./gradlew :app:assembleDebug
```

El APK queda en `android/app/build/outputs/apk/debug/app-debug.apk`.
