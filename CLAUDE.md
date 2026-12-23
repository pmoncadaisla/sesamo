# Sésamo (repo `maspassword`) — instrucciones para Claude

El producto se llama **Sésamo** ("sesamo" donde no se puede acentuar: nombres de fichero, bundle macOS, artefactos). Los identificadores internos (módulo Go, imagen Docker, servicio Cloud Run, paquetes `com.maspassword.*`) conservan `maspassword`.

## Al terminar trabajo: release + despliegue

Siempre que terminemos algo y esté mergeado en `main`, se publica release en GitHub y se despliega en Cloud Run. Las dos cosas, en ese orden.

1. **Release en GitHub**: crear y pushear un tag semántico (el último: `git tag --sort=-v:refname | head -1`):

   ```bash
   git tag vX.Y.Z && git push origin vX.Y.Z
   ```

   El workflow `release.yml` ejecuta los tests, compila el `.dmg` universal de macOS, verifica el build de iOS, compila el `.apk` de Android, empaqueta el zip de la extensión y construye la imagen Docker multi-arch, y publica la Release. Esperar a que acabe en verde: `gh run watch`.

2. **Desplegar en Cloud Run**. Producción es el proyecto `mm-sesamo-prod` (servicio `sesamo`, región `europe-southwest1`, dominio https://opensesamo.com). La imagen es la que `release.yml` publica en GHCR; se copia al registry de producción (la tag va sin `v`, ej. `0.22.0`):

   ```bash
   SRC=ghcr.io/pmoncadaisla/sesamo:X.Y.Z
   DST=europe-docker.pkg.dev/mm-sesamo-prod/container-images/sesamo:X.Y.Z
   docker pull --platform linux/amd64 "${SRC}" && docker tag "${SRC}" "${DST}" && docker push "${DST}"
   gcloud run deploy sesamo --project=mm-sesamo-prod --region=europe-southwest1 --image="${DST}"
   ```

   `gcloud run deploy --image` conserva las env vars y la configuración de la revisión anterior (Cloud SQL, SSO, Mailgun, `HOSTED_API=true`). No usar `scripts/deploy-gcp.sh` para redespliegues: es para crear la infraestructura desde cero y rota secretos si no encuentra `.db-password`/`.jwt-secret` en el directorio.

3. **Verificar**: `curl https://opensesamo.com/auth/mode` debe devolver la versión nueva.

Antes de desplegar cambios de frontend, subir `CACHE_NAME` en `web/sw.js`; si no, los clientes con la PWA instalada siguen sirviendo los assets viejos.
