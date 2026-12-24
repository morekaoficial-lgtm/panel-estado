"use strict";
/*
 * panel-estado — Panel web de estado y salud de las apps del droplet
 * (PM2 + sistema), con auditoría manual y visor de logs. Solo lectura.
 *
 * Sin dependencias externas (Node >= 18). Escucha SOLO en 127.0.0.1:3170;
 * el acceso público es vía nginx (webhook.shopyenterprise.com/panel-estado).
 *
 * Contraseña: se define UNA vez desde la página de captura de un solo uso
 * (/captura + clave desechable en capture-token.txt). En el .env solo se
 * guarda el hash scrypt (PANEL_PASSWORD_HASH), nunca la contraseña.
 *
 * Uso:
 *   node server.js            -> servidor web
 *   node server.js --auditar  -> corre la auditoría una vez, escribe
 *                                state.json y termina (para la precarga).
 */
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { execFile } = require("child_process");

// --- Carga simple de .env (sin dependencias) ---
(function loadEnv() {
  try {
    const raw = fs.readFileSync(path.join(__dirname, ".env"), "utf8");
    for (const line of raw.split(/\r?\n/)) {
      const t = line.trim();
      if (!t || t.startsWith("#")) continue;
      const i = t.indexOf("=");
      if (i < 0) continue;
      const k = t.slice(0, i).trim();
      const v = t.slice(i + 1).trim();
      if (!(k in process.env)) process.env[k] = v;
    }
  } catch (_) {
    /* sin .env: arranca igual, en modo «sin configurar» */
  }
})();

const CFG = {
  host: process.env.HOST || "127.0.0.1",
  port: parseInt(process.env.PORT || "3170", 10),
  passwordHash: (process.env.PANEL_PASSWORD_HASH || "").trim(),
};

const STATE_FILE = path.join(__dirname, "state.json");
const TOKEN_FILE = path.join(__dirname, "capture-token.txt");
const ENV_FILE = path.join(__dirname, ".env");
const PM2_BIN = "/usr/bin/pm2";

// Puertos conocidos por app (inventario 24-dic-2026) y cuáles exponen /health.
const APP_PORTS = {
  "product-sync-bsale": 3004,
  "webhook-ml": 3000,
  "inventory-credit": 3001,
  "marketplace-profit-app": 3003,
  "shopify-migrator": 3005,
  "ml-inventory-dashboard": 8080,
  "bsale-amazon-sync": 3006,
  "shopify-amazon-publisher": 3007,
  "cotizador-china": 4000,
  "nomina-shopy": 3200,
  "informes": 4593,
  "whatsapp-webhook": 3110,
  "amazon-sp-api": 3120,
  "tiktok-shop-sync": 3130,
  "shein-sync": 3140,
  "aliexpress-sync": 3150,
  "mercado-envios-bsale": 3160,
};
const APPS_CON_HEALTH = new Set([
  "product-sync-bsale",
  "shopify-migrator",
  "ml-inventory-dashboard",
  "informes",
  "amazon-sp-api",
  "tiktok-shop-sync",
  "shein-sync",
  "aliexpress-sync",
  "mercado-envios-bsale",
]);

// ---------------------------------------------------------------- utilidades
function esc(s) {
  return String(s == null ? "" : s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function fmtDuracion(seg) {
  if (seg == null || !isFinite(seg)) return "—";
  seg = Math.max(0, Math.floor(seg));
  const d = Math.floor(seg / 86400);
  const h = Math.floor((seg % 86400) / 3600);
  const m = Math.floor((seg % 3600) / 60);
  if (d > 0) return `${d} d ${h} h`;
  if (h > 0) return `${h} h ${m} min`;
  if (m > 0) return `${m} min`;
  return `${seg} s`;
}

function fmtFecha(iso) {
  if (!iso) return "—";
  try {
    return new Date(iso).toLocaleString("es-MX", {
      timeZone: "America/Mexico_City",
      dateStyle: "medium",
      timeStyle: "short",
    });
  } catch (_) {
    return iso;
  }
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, 64);
  return `scrypt:${salt.toString("hex")}:${hash.toString("hex")}`;
}

function verifyPassword(password, stored) {
  try {
    const [scheme, saltHex, hashHex] = String(stored).split(":");
    if (scheme !== "scrypt" || !saltHex || !hashHex) return false;
    const esperado = Buffer.from(hashHex, "hex");
    const calculado = crypto.scryptSync(password, Buffer.from(saltHex, "hex"), esperado.length);
    return crypto.timingSafeEqual(esperado, calculado);
  } catch (_) {
    return false;
  }
}

// ------------------------------------------------------- recolección de datos
function pm2Jlist() {
  return new Promise((resolve, reject) => {
    execFile(PM2_BIN, ["jlist"], { maxBuffer: 16 * 1024 * 1024, timeout: 20000 }, (err, stdout) => {
      if (err) return reject(err);
      try {
        resolve(JSON.parse(stdout));
      } catch (e) {
        reject(e);
      }
    });
  });
}

function httpProbar(puerto, ruta, timeoutMs = 3000) {
  return new Promise((resolve) => {
    const req = http.get(
      { host: "127.0.0.1", port: puerto, path: ruta, timeout: timeoutMs },
      (res) => {
        res.resume();
        res.on("end", () => resolve(res.statusCode));
      }
    );
    req.on("timeout", () => {
      req.destroy();
      resolve(null);
    });
    req.on("error", () => resolve(null));
  });
}

// Lee solo el final del archivo (para no cargar la RAM con logs enormes).
function leerTail(rutaArchivo, maxBytes, maxLineas) {
  try {
    const st = fs.statSync(rutaArchivo);
    const len = Math.min(st.size, maxBytes);
    const fd = fs.openSync(rutaArchivo, "r");
    const buf = Buffer.alloc(len);
    fs.readSync(fd, buf, 0, len, st.size - len);
    fs.closeSync(fd);
    let texto = buf.toString("utf8");
    if (st.size > len) {
      const corte = texto.indexOf("\n");
      if (corte >= 0) texto = texto.slice(corte + 1);
    }
    const lineas = texto.split(/\r?\n/);
    return { lineas: lineas.slice(-maxLineas), size: st.size, mtimeMs: st.mtimeMs };
  } catch (_) {
    return { lineas: [], size: 0, mtimeMs: 0 };
  }
}

const RE_ERROR = /error|exception|unhandled|fatal|ECONNREFUSED|EADDRINUSE/i;
const RE_TS = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2}))?/;

function contarErrores24h(rutaErr) {
  if (!rutaErr) return 0;
  const ahora = Date.now();
  const desde = ahora - 24 * 3600 * 1000;
  const { lineas, mtimeMs } = leerTail(rutaErr, 512 * 1024, 4000);
  if (!mtimeMs || mtimeMs < desde) return 0; // el log no se escribe desde hace +24 h
  let n = 0;
  for (const linea of lineas) {
    if (!RE_ERROR.test(linea)) continue;
    const m = RE_TS.exec(linea.trim());
    if (m) {
      const t = Date.parse(`${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6] || "00"}`);
      if (isFinite(t) && t < desde) continue; // línea vieja, fuera de la ventana
    }
    n++;
  }
  return n;
}

function infoSistema() {
  const os = require("os");
  let disco = null;
  try {
    const s = fs.statfsSync("/");
    const total = s.blocks * s.bsize;
    const libre = s.bavail * s.bsize;
    disco = {
      totalGB: +(total / 1073741824).toFixed(1),
      usadoGB: +((total - libre) / 1073741824).toFixed(1),
      libreGB: +(libre / 1073741824).toFixed(1),
      usoPct: Math.round(((total - libre) / total) * 100),
    };
  } catch (_) {}
  let mem = { totalMB: Math.round(os.totalmem() / 1048576), libreMB: Math.round(os.freemem() / 1048576) };
  try {
    const mi = fs.readFileSync("/proc/meminfo", "utf8");
    const get = (k) => {
      const m = new RegExp(`^${k}:\\s+(\\d+)`, "m").exec(mi);
      return m ? Math.round(parseInt(m[1], 10) / 1024) : null;
    };
    const disp = get("MemAvailable");
    if (disp != null) mem.disponibleMB = disp;
    mem.swapTotalMB = get("SwapTotal");
    mem.swapLibreMB = get("SwapFree");
    if (mem.swapTotalMB != null && mem.swapLibreMB != null)
      mem.swapUsadoMB = mem.swapTotalMB - mem.swapLibreMB;
  } catch (_) {}
  return {
    disco,
    memoria: mem,
    uptimeSeg: Math.floor(os.uptime()),
    carga: os.loadavg().map((x) => +x.toFixed(2)),
  };
}

function dockerPs() {
  return new Promise((resolve) => {
    execFile(
      "docker",
      ["ps", "-a", "--format", "{{.Names}}\t{{.Status}}"],
      { timeout: 15000 },
      (err, stdout) => {
        if (err) return resolve([]);
        resolve(
          stdout
            .split(/\r?\n/)
            .filter(Boolean)
            .map((l) => {
              const [nombre, ...resto] = l.split("\t");
              return { nombre, estado: resto.join(" ") };
            })
        );
      }
    );
  });
}

async function recolectar(auditoriaCompleta) {
  const lista = await pm2Jlist();
  const apps = [];
  for (const p of lista) {
    const env = p.pm2_env || {};
    const nombre = p.name;
    const estadoPm2 = env.status || "desconocido";
    const puerto =
      APP_PORTS[nombre] ||
      (env.PORT ? parseInt(env.PORT, 10) : null) ||
      null;
    let salud = "Sin endpoint";
    if (puerto && APPS_CON_HEALTH.has(nombre)) {
      const code = await httpProbar(puerto, "/health");
      salud = code === 200 ? "OK" : "Con falla";
    } else if (puerto && estadoPm2 === "online") {
      // Sin /health: basta que el puerto responda HTTP para «Sin endpoint».
      await httpProbar(puerto, "/");
      salud = "Sin endpoint";
    }
    const app = {
      nombre,
      estado: estadoPm2 === "online" ? "En línea" : estadoPm2 === "stopped" ? "Detenido" : "Error",
      estadoPm2,
      salud,
      puerto,
      uptimeSeg: env.pm_uptime ? Math.floor((Date.now() - env.pm_uptime) / 1000) : null,
      reinicios: env.restart_time || 0,
      memoriaMB: p.monit && p.monit.memory ? +(p.monit.memory / 1048576).toFixed(1) : null,
      cpu: p.monit ? p.monit.cpu : null,
      pid: p.pid || null,
      logOut: env.pm_out_log_path || null,
      logErr: env.pm_err_log_path || null,
    };
    if (auditoriaCompleta) {
      app.errores24h = contarErrores24h(app.logErr);
    }
    apps.push(app);
  }
  apps.sort((a, b) => a.nombre.localeCompare(b.nombre));
  return { apps, sistema: infoSistema() };
}

// Caché ligera del estado en vivo (30 s) para el tablero.
let cacheVivo = { ts: 0, datos: null };
async function estadoVivo() {
  const ahora = Date.now();
  if (cacheVivo.datos && ahora - cacheVivo.ts < 30000) return cacheVivo.datos;
  const datos = await recolectar(false);
  cacheVivo = { ts: ahora, datos };
  return datos;
}

function leerEstadoGuardado() {
  try {
    return JSON.parse(fs.readFileSync(STATE_FILE, "utf8"));
  } catch (_) {
    return null;
  }
}

async function ejecutarAuditoria() {
  const { apps, sistema } = await recolectar(true);
  const docker = await dockerPs();
  const estado = {
    auditadoEn: new Date().toISOString(),
    sistema,
    apps: apps.map((a) => ({
      nombre: a.nombre,
      estado: a.estado,
      salud: a.salud,
      puerto: a.puerto,
      uptimeSeg: a.uptimeSeg,
      reinicios: a.reinicios,
      memoriaMB: a.memoriaMB,
      errores24h: a.errores24h || 0,
      auditado: true,
    })),
    docker,
  };
  fs.writeFileSync(STATE_FILE, JSON.stringify(estado, null, 2));
  cacheVivo = { ts: 0, datos: null }; // forzar refresco del tablero
  return estado;
}

// ------------------------------------------------------------------- sesiones
const sesiones = new Map(); // token -> expira (ms)
function crearSesion() {
  const token = crypto.randomBytes(32).toString("hex");
  sesiones.set(token, Date.now() + 12 * 3600 * 1000);
  return token;
}
function sesionValida(req) {
  const m = /(?:^|;\s*)panel_sesion=([a-f0-9]{64})/.exec(req.headers.cookie || "");
  if (!m) return false;
  const exp = sesiones.get(m[1]);
  if (!exp) return false;
  if (Date.now() > exp) {
    sesiones.delete(m[1]);
    return false;
  }
  return true;
}
function destruirSesion(req) {
  const m = /(?:^|;\s*)panel_sesion=([a-f0-9]{64})/.exec(req.headers.cookie || "");
  if (m) sesiones.delete(m[1]);
}

// --------------------------------------------------------------------- vistas
const CSS = `
  * { box-sizing: border-box; }
  body { font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; margin: 0; background: #f4f6f8; color: #1c2733; }
  header { background: #256BA2; color: #fff; padding: 14px 20px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; }
  header h1 { font-size: 19px; margin: 0; }
  header .sub { font-size: 12.5px; opacity: .85; }
  main { max-width: 1080px; margin: 0 auto; padding: 18px 14px 40px; }
  .card { background: #fff; border: 1px solid #dde3e8; border-radius: 10px; padding: 14px 16px; margin-bottom: 16px; }
  .card h2 { font-size: 15px; margin: 0 0 10px; color: #256BA2; }
  .sysgrid { display: flex; flex-wrap: wrap; gap: 10px 26px; font-size: 14px; }
  table { width: 100%; border-collapse: collapse; font-size: 13.5px; background: #fff; }
  th, td { text-align: left; padding: 8px 9px; border-bottom: 1px solid #e6ebef; vertical-align: top; }
  th { background: #eef3f7; color: #33566e; font-size: 12.5px; text-transform: uppercase; letter-spacing: .02em; }
  .badge { display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 12px; font-weight: 600; white-space: nowrap; }
  .ok { background: #e2f4e5; color: #177245; }
  .bad { background: #fde3e3; color: #b3261e; }
  .warn { background: #fdf0d5; color: #8a6100; }
  .muted { color: #68737d; }
  .btn { display: inline-block; background: #256BA2; color: #fff; border: 0; border-radius: 7px; padding: 7px 13px; font-size: 13.5px; cursor: pointer; text-decoration: none; }
  .btn.sec { background: #e8eef2; color: #256BA2; }
  .btn:hover { filter: brightness(1.07); }
  pre.log { background: #10161c; color: #d6e2ec; padding: 14px; border-radius: 9px; overflow: auto; font-size: 12px; line-height: 1.45; max-height: 72vh; white-space: pre-wrap; word-break: break-word; }
  .loginbox { max-width: 360px; margin: 9vh auto; background: #fff; border: 1px solid #dde3e8; border-radius: 12px; padding: 24px; }
  .loginbox h1 { font-size: 19px; margin: 0 0 4px; color: #256BA2; }
  label { display: block; font-size: 13.5px; margin: 13px 0 5px; font-weight: 600; }
  input[type=password], input[type=text] { width: 100%; padding: 10px; border: 1px solid #c3ced6; border-radius: 7px; font-size: 15px; }
  .err { background: #fde3e3; color: #b3261e; border-radius: 7px; padding: 9px 12px; font-size: 13.5px; margin-top: 12px; }
  .okmsg { background: #e2f4e5; color: #177245; border-radius: 7px; padding: 9px 12px; font-size: 13.5px; margin-top: 12px; }
  .rowbtns { display: flex; gap: 8px; flex-wrap: wrap; margin: 12px 0; }
  footer { text-align: center; color: #8a97a3; font-size: 12px; padding: 10px; }
`;

function pagina(titulo, cuerpo, extraHead = "") {
  return `<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(titulo)} — Panel de estado</title>
<style>${CSS}</style>
${extraHead}
</head>
<body>
${cuerpo}
</body>
</html>`;
}

function vistaLogin(error) {
  return pagina(
    "Entrar",
    `<div class="loginbox">
      <h1>Panel de estado</h1>
      <div class="muted">Apps de DigitalOcean — Moreka / Nebro</div>
      <form method="post" action="login">
        <label for="pw">Contraseña del panel</label>
        <input type="password" id="pw" name="password" autocomplete="current-password" required autofocus>
        <div style="margin-top:16px"><button class="btn" type="submit" style="width:100%">Entrar</button></div>
        ${error ? `<div class="err">${esc(error)}</div>` : ""}
      </form>
    </div>`
  );
}

function vistaSinConfigurar() {
  return pagina(
    "Sin configurar",
    `<div class="loginbox">
      <h1>Panel de estado</h1>
      <p>El panel aún no tiene contraseña. Eduardo debe completar la
      <strong>captura de un solo uso</strong> para definirla.</p>
    </div>`
  );
}

function badgeEstado(estado) {
  if (estado === "En línea") return `<span class="badge ok">En línea</span>`;
  if (estado === "Detenido") return `<span class="badge warn">Detenido</span>`;
  return `<span class="badge bad">${esc(estado)}</span>`;
}
function badgeSalud(salud) {
  if (salud === "OK") return `<span class="badge ok">OK</span>`;
  if (salud === "Con falla") return `<span class="badge bad">Con falla</span>`;
  return `<span class="badge warn">Sin endpoint</span>`;
}

async function vistaTablero() {
  const vivo = await estadoVivo();
  const guardado = leerEstadoGuardado();
  const auditPorApp = new Map();
  if (guardado && Array.isArray(guardado.apps))
    for (const a of guardado.apps) auditPorApp.set(a.nombre, a);

  const s = vivo.sistema;
  const sysHtml = s
    ? `<div class="sysgrid">
        <div><strong>Disco:</strong> ${s.disco ? `${s.disco.usadoGB} de ${s.disco.totalGB} GB (${s.disco.usoPct}%)` : "—"}</div>
        <div><strong>RAM:</strong> ${s.memoria.disponibleMB != null ? `${s.memoria.disponibleMB} MB disponibles` : `${s.memoria.libreMB} MB libres`} de ${s.memoria.totalMB} MB</div>
        <div><strong>Swap:</strong> ${s.memoria.swapUsadoMB != null ? `${s.memoria.swapUsadoMB} de ${s.memoria.swapTotalMB} MB en uso` : "—"}</div>
        <div><strong>Servidor encendido:</strong> ${fmtDuracion(s.uptimeSeg)}</div>
        <div><strong>Carga:</strong> ${s.carga ? s.carga.join(" · ") : "—"}</div>
      </div>`
    : `<div class="muted">Sin datos del sistema.</div>`;

  const filas = vivo.apps
    .map((a) => {
      const au = auditPorApp.get(a.nombre);
      return `<tr>
        <td><strong>${esc(a.nombre)}</strong></td>
        <td>${badgeEstado(a.estado)}</td>
        <td>${badgeSalud(a.salud)}</td>
        <td>${a.puerto || "—"}</td>
        <td>${fmtDuracion(a.uptimeSeg)}</td>
        <td>${a.reinicios}</td>
        <td>${a.memoriaMB != null ? a.memoriaMB + " MB" : "—"}</td>
        <td>${au ? au.errores24h : "—"}</td>
        <td>${au && au.auditado ? `Auditado ✓<br><span class="muted">${esc(fmtFecha(guardado.auditadoEn))}</span>` : `<span class="muted">Sin auditar</span>`}</td>
        <td><a class="btn sec" href="log?app=${encodeURIComponent(a.nombre)}">Ver log</a></td>
      </tr>`;
    })
    .join("\n");

  const dockerHtml =
    guardado && Array.isArray(guardado.docker) && guardado.docker.length
      ? `<div class="card"><h2>Contenedores Docker (última auditoría)</h2>
         <div class="sysgrid">${guardado.docker
           .map(
             (c) =>
               `<div><strong>${esc(c.nombre)}</strong><br><span class="muted">${esc(c.estado)}</span></div>`
           )
           .join("")}</div></div>`
      : "";

  return pagina(
    "Tablero",
    `<header>
       <div><h1>Panel de estado — DigitalOcean</h1>
       <div class="sub">Actualización automática cada 60 s · Última auditoría: ${guardado ? esc(fmtFecha(guardado.auditadoEn)) : "nunca"}</div></div>
       <form method="post" action="logout"><button class="btn sec" type="submit">Salir</button></form>
     </header>
     <main>
       <div class="card"><h2>Salud del sistema</h2>${sysHtml}</div>
       <div class="rowbtns">
         <form method="post" action="auditar"><button class="btn" type="submit">Auditar ahora</button></form>
       </div>
       <div class="card" style="padding:0; overflow:auto">
         <table>
           <thead><tr>
             <th>App</th><th>Estado</th><th>Salud</th><th>Puerto</th><th>Uptime</th>
             <th>Reinicios</th><th>Memoria</th><th>Errores 24 h</th><th>Auditoría</th><th>Log</th>
           </tr></thead>
           <tbody>${filas}</tbody>
         </table>
       </div>
       ${dockerHtml}
       <footer>Panel de solo lectura · panel-estado · Los errores de 24 h y los contenedores se actualizan con «Auditar ahora».</footer>
     </main>`,
    `<meta http-equiv="refresh" content="60">`
  );
}

function vistaLog(app, tipo, lineas, sizeBytes) {
  const otro = tipo === "out" ? "err" : "out";
  return pagina(
    `Log de ${app}`,
    `<header>
       <div><h1>Log — ${esc(app)}</h1>
       <div class="sub">${tipo === "out" ? "Salida (stdout)" : "Errores (stderr)"} · últimas ${lineas.length} líneas · archivo de ${sizeBytes ? (sizeBytes / 1048576).toFixed(2) + " MB" : "0 MB"}</div></div>
       <a class="btn sec" href="./">Volver al tablero</a>
     </header>
     <main>
       <div class="rowbtns">
         <a class="btn ${tipo === "out" ? "" : "sec"}" href="log?app=${encodeURIComponent(app)}&tipo=out">Salida</a>
         <a class="btn ${tipo === "err" ? "" : "sec"}" href="log?app=${encodeURIComponent(app)}&tipo=err">Errores</a>
         <a class="btn sec" href="log?app=${encodeURIComponent(app)}&tipo=${tipo}">Actualizar</a>
       </div>
       <pre class="log">${esc(lineas.join("\n")) || "(sin contenido)"}</pre>
     </main>`
  );
}

function vistaCaptura(error) {
  return pagina(
    "Configurar contraseña",
    `<div class="loginbox">
      <h1>Panel de estado — primera configuración</h1>
      <div class="muted">Página de un solo uso. Al guardar, esta página se desactiva para siempre.</div>
      <form method="post" action="captura">
        <label for="clave">Clave de acceso de un solo uso</label>
        <input type="text" id="clave" name="clave" autocomplete="off" required>
        <label for="pw1">Contraseña nueva para el panel</label>
        <input type="password" id="pw1" name="password" autocomplete="new-password" required>
        <label for="pw2">Repite la contraseña</label>
        <input type="password" id="pw2" name="password2" autocomplete="new-password" required>
        <div style="margin-top:16px"><button class="btn" type="submit" style="width:100%">Guardar contraseña</button></div>
        ${error ? `<div class="err">${esc(error)}</div>` : ""}
      </form>
    </div>`
  );
}

// ------------------------------------------------------------------ servidor
function leerCuerpo(req) {
  return new Promise((resolve) => {
    let datos = "";
    req.on("data", (c) => {
      datos += c;
      if (datos.length > 65536) req.destroy();
    });
    req.on("end", () => resolve(new URLSearchParams(datos)));
    req.on("error", () => resolve(new URLSearchParams()));
  });
}

function enviar(res, code, html, headers = {}) {
  res.writeHead(code, { "Content-Type": "text/html; charset=utf-8", ...headers });
  res.end(html);
}

function capturaDisponible() {
  try {
    return Boolean(fs.readFileSync(TOKEN_FILE, "utf8").trim()) && !CFG.passwordHash;
  } catch (_) {
    return false;
  }
}

async function manejarCaptura(req, res) {
  if (!capturaDisponible()) {
    return enviar(
      res,
      410,
      pagina("No disponible", `<div class="loginbox"><h1>Panel de estado</h1><p>Esta página ya fue utilizada o el panel ya tiene contraseña.</p></div>`)
    );
  }
  if (req.method === "GET") return enviar(res, 200, vistaCaptura());
  const form = await leerCuerpo(req);
  const clave = (form.get("clave") || "").trim();
  const pw1 = form.get("password") || "";
  const pw2 = form.get("password2") || "";
  let tokenGuardado = "";
  try {
    tokenGuardado = fs.readFileSync(TOKEN_FILE, "utf8").trim();
  } catch (_) {}
  const a = Buffer.from(clave);
  const b = Buffer.from(tokenGuardado);
  const claveOk = a.length === b.length && a.length > 0 && crypto.timingSafeEqual(a, b);
  if (!claveOk) return enviar(res, 403, vistaCaptura("La clave de acceso no es correcta. La página sigue activa: revisa la clave e inténtalo de nuevo."));
  if (pw1.length < 8) return enviar(res, 400, vistaCaptura("La contraseña debe tener al menos 8 caracteres."));
  if (pw1 !== pw2) return enviar(res, 400, vistaCaptura("Las contraseñas no coinciden."));

  // Guardar SOLO el hash en el .env (preservando otras variables).
  const hash = hashPassword(pw1);
  let envTexto = "";
  try {
    envTexto = fs.readFileSync(ENV_FILE, "utf8");
  } catch (_) {}
  if (/^PANEL_PASSWORD_HASH=/m.test(envTexto)) {
    envTexto = envTexto.replace(/^PANEL_PASSWORD_HASH=.*$/m, `PANEL_PASSWORD_HASH=${hash}`);
  } else {
    envTexto += `\nPANEL_PASSWORD_HASH=${hash}\n`;
  }
  fs.writeFileSync(ENV_FILE, envTexto, { mode: 0o600 });
  try {
    fs.unlinkSync(TOKEN_FILE); // la captura queda invalidada para siempre
  } catch (_) {}
  CFG.passwordHash = hash;

  enviar(
    res,
    200,
    pagina(
      "Listo",
      `<div class="loginbox"><h1>Contraseña guardada ✓</h1>
       <p>El panel ya tiene contraseña y esta página quedó desactivada.</p>
       <p><a class="btn" href="./">Ir al panel</a></p></div>`
    )
  );
  // Reiniciar el proceso (PM2 lo levanta con el .env nuevo) en segundo plano.
  setTimeout(() => {
    try {
      const { spawn } = require("child_process");
      const p = spawn(PM2_BIN, ["restart", "panel-estado"], { detached: true, stdio: "ignore" });
      p.unref();
      setTimeout(() => process.exit(0), 2500); // respaldo por si el restart no llega
    } catch (_) {
      process.exit(0);
    }
  }, 600);
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, "http://127.0.0.1");
    const ruta = url.pathname;

    if (ruta === "/health") {
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(
        JSON.stringify({
          servicio: "panel-estado",
          status: "ok",
          configurado: Boolean(CFG.passwordHash),
          puerto: CFG.port,
          hora: new Date().toISOString(),
        })
      );
    }

    if (ruta === "/captura") return manejarCaptura(req, res);

    if (!CFG.passwordHash) return enviar(res, 200, vistaSinConfigurar());

    if (ruta === "/login") {
      if (req.method === "GET") return enviar(res, 200, vistaLogin());
      const form = await leerCuerpo(req);
      const pw = form.get("password") || "";
      if (verifyPassword(pw, CFG.passwordHash)) {
        const token = crearSesion();
        return enviar(res, 302, "", {
          Location: "./",
          "Set-Cookie": `panel_sesion=${token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=43200`,
        });
      }
      return enviar(res, 401, vistaLogin("Contraseña incorrecta."));
    }

    if (!sesionValida(req)) {
      return enviar(res, 302, "", { Location: "login" });
    }

    if (ruta === "/logout" && req.method === "POST") {
      destruirSesion(req);
      return enviar(res, 302, "", {
        Location: "login",
        "Set-Cookie": "panel_sesion=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0",
      });
    }

    if (ruta === "/") {
      return enviar(res, 200, await vistaTablero());
    }

    if (ruta === "/auditar" && req.method === "POST") {
      await ejecutarAuditoria();
      return enviar(res, 302, "", { Location: "./" });
    }

    if (ruta === "/log") {
      const nombre = url.searchParams.get("app") || "";
      const tipo = url.searchParams.get("tipo") === "err" ? "err" : "out";
      const vivo = await estadoVivo();
      const app = vivo.apps.find((a) => a.nombre === nombre);
      if (!app) return enviar(res, 404, pagina("No encontrada", `<div class="loginbox"><h1>App no encontrada</h1><p><a class="btn" href="./">Volver</a></p></div>`));
      const archivo = tipo === "err" ? app.logErr : app.logOut;
      if (!archivo) return enviar(res, 200, vistaLog(nombre, tipo, ["(esta app no tiene archivo de log registrado en PM2)"], 0));
      const { lineas, size } = leerTail(archivo, 256 * 1024, 200);
      return enviar(res, 200, vistaLog(nombre, tipo, lineas, size));
    }

    return enviar(res, 404, pagina("404", `<div class="loginbox"><h1>No encontrado</h1><p><a class="btn" href="./">Volver al tablero</a></p></div>`));
  } catch (e) {
    try {
      enviar(res, 500, pagina("Error", `<div class="loginbox"><h1>Error interno</h1><p>${esc(e && e.message)}</p></div>`));
    } catch (_) {}
  }
});

// ---------------------------------------------------------------------- main
if (process.argv.includes("--auditar")) {
  ejecutarAuditoria()
    .then((e) => {
      console.log(`Auditoría guardada en state.json — ${e.apps.length} apps, ${e.docker.length} contenedores.`);
      process.exit(0);
    })
    .catch((e) => {
      console.error("Error en auditoría:", e);
      process.exit(1);
    });
} else {
  server.listen(CFG.port, CFG.host, () => {
    console.log(`panel-estado escuchando en http://${CFG.host}:${CFG.port} (configurado: ${Boolean(CFG.passwordHash)})`);
  });
}
