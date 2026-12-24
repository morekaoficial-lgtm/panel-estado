# panel-estado

Panel web de **estado y salud** de todas las apps que corren en el droplet de
DigitalOcean de Eduardo (Moreka / Nebro), con auditoría manual y visor de logs.
Es de **solo lectura**: no arranca, detiene ni modifica ningún servicio.

- **Tecnología:** Node.js puro, sin dependencias. Escucha solo en
  `127.0.0.1:3170`; el acceso público es vía nginx en
  `https://webhook.shopyenterprise.com/panel-estado`.
- **Proceso:** PM2 `panel-estado`, carpeta `/opt/panel-estado`.

## Qué muestra

- Tarjeta de salud del sistema: disco, RAM, swap, tiempo encendido y carga.
- Tabla de apps de PM2: estado (En línea / Detenido / Error), salud
  (OK / Con falla / Sin endpoint), puerto, uptime, reinicios, memoria,
  errores de las últimas 24 h y marca de auditoría («Auditado ✓» con fecha).
- Botón **«Ver log»**: últimas ~200 líneas del log de salida y de error de
  cada app, tal como los registra PM2.
- Botón **«Auditar ahora»**: re-ejecuta la auditoría completa (estado PM2 +
  prueba de salud por app + conteo de errores 24 h + contenedores Docker) y
  la guarda con sello de tiempo en `state.json`.
- La página se refresca sola cada 60 s (estado en vivo ligero, cacheado 30 s).

## Salud de cada app

- Si la app expone `GET /health`, se prueba ese endpoint (200 = OK).
- Si no expone endpoint de salud, se marca **«Sin endpoint»** y su salud se
  sigue del estado del proceso y de que su puerto responda.

## Contraseña y captura de un solo uso

El panel exige contraseña para entrar (expone logs). La contraseña se define
**una sola vez** desde `https://webhook.shopyenterprise.com/panel-estado/captura`
con una clave desechable que vive en `/opt/panel-estado/capture-token.txt`
(permiso 600). Al guardar:

1. La contraseña se guarda **solo como hash scrypt** en el `.env`
   (`PANEL_PASSWORD_HASH`), nunca en claro.
2. El archivo de la clave se borra: la página de captura queda invalidada
   para siempre.
3. El proceso se reinicia para tomar el nuevo `.env`.

Las sesiones son cookies `httpOnly` con token aleatorio guardado en memoria
(12 h); al reiniciar el proceso hay que volver a entrar.

## Auditoría desde terminal

```bash
cd /opt/panel-estado && node server.js --auditar
```

Corre la misma auditoría del botón y actualiza `state.json` sin pasar por la web.

## Archivos

| Archivo | Qué es |
|---|---|
| `server.js` | Todo el servicio (web, auditoría, visor de logs). |
| `.env` | Configuración y hash de la contraseña (600, nunca al repo). |
| `state.json` | Última auditoría guardada (generado, nunca al repo). |
| `capture-token.txt` | Clave desechable de la captura (600; se borra al usarse). |
