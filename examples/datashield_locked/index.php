<?php
// Página para visitantes bloqueados por la lista Data-Shield (plugin de Zoraxy, block_page_url).
// El plugin redirige con ?ip=&host=&reason=&time= ; aquí solo se muestran, validados, y se registra el bloqueo.
$datos = getenv('DATOS_DIR') ?: '/var/data';
$nonce = base64_encode(random_bytes(16));
$ref   = strtoupper(bin2hex(random_bytes(4)));

http_response_code(403);
header('Content-Type: text/html; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header_remove('X-Powered-By');
header("Content-Security-Policy: default-src 'none'; script-src 'nonce-$nonce'; "
    . "style-src 'nonce-$nonce'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");

function e(string $t): string {
    return htmlspecialchars($t, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

// Último valor de X-Forwarded-For: el que agrega Zoraxy (el parámetro ip de la URL no se usa: cualquiera puede escribirlo)
$partes = explode(',', $_SERVER['HTTP_X_FORWARDED_FOR'] ?? $_SERVER['REMOTE_ADDR']);
$ip = trim(end($partes));
if (!filter_var($ip, FILTER_VALIDATE_IP)) {
    $ip = $_SERVER['REMOTE_ADDR'];
}

// Sitio de origen: llega en la URL, es solo informativo y se valida
$h = $_GET['host'] ?? $_GET['h'] ?? '';
$host = is_string($h) && preg_match('/^[A-Za-z0-9.\-]{1,120}(:\d{1,5})?$/', $h) ? $h : '-';
$hora = gmdate('Y-m-d H:i:s') . ' UTC';

// Motivo: lo completa el plugin ("list" = lista Data-Shield, "manual" = bloqueo manual); solo se aceptan esos valores
$motivos = ['list' => 'Lista Data-Shield · Data-Shield list', 'manual' => 'Bloqueo manual · Manual block'];
$r = $_GET['reason'] ?? $_GET['r'] ?? '';
$lista = is_string($r) && isset($motivos[$r]) ? $r : '';
$motivo = $lista !== '' ? $motivos[$lista] : '-';

// Registro (el monitor de Zoraxy desde la red interna no se anota)
$log = "$datos/datashield.log";
$esMonitor = str_starts_with($_SERVER['HTTP_USER_AGENT'] ?? '', 'zoraxy-uptime/')
    && !filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE);
if (!$esMonitor) {
    if (is_file($log) && filesize($log) > 5000000) {
        @rename($log, "$log.1");
    }
    $linea = json_encode(['fecha' => gmdate('c'), 'ref' => $ref, 'ip' => $ip, 'sitio' => $host,
        'motivo' => $lista !== '' ? $lista : '-'], JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_SLASHES);
    if (@file_put_contents($log, "$linea\n", FILE_APPEND | LOCK_EX) === false) {
        error_log("pagina-bloqueo: no se pudo escribir en $log");
    }
}
?>
<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<meta name="referrer" content="no-referrer">
<title>Acceso bloqueado · Access blocked</title>
<style nonce="<?= $nonce ?>">
  :root { --purple:#1e4fa3; --purple2:#3b82f6; --orange:#22d3ee; --ink:#f0f7ff; --mute:#9fb6d6; }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html, body { height: 100%; }
  body {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    color: var(--ink);
    background: radial-gradient(1200px 800px at 50% 40%, #0c2447 0%, #081428 55%, #040a16 100%);
    overflow-x: hidden;
  }
  #bg { position: fixed; inset: 0; width: 100%; height: 100%; display: block; }
  main {
    position: relative; z-index: 1; min-height: 100%;
    display: flex; align-items: center; justify-content: center; padding: 24px 16px;
    pointer-events: none;
  }
  .card {
    pointer-events: auto;
    width: min(560px, 100%);
    padding: 28px 28px 22px;
    border-radius: 20px;
    background: rgba(8, 18, 40, .5);
    border: 1px solid rgba(125, 170, 250, .28);
    box-shadow: 0 20px 60px rgba(0,0,0,.45), 0 0 0 1px rgba(255,255,255,.03) inset;
    -webkit-backdrop-filter: blur(2px); backdrop-filter: blur(2px);
    text-align: center;
  }
  .logo { width: 132px; height: 132px; display: block; margin: -4px auto 6px; filter: drop-shadow(0 8px 22px rgba(90,79,163,.55)); }
  h1 { font-size: clamp(1.5rem, 5vw, 2rem); letter-spacing: .01em; }
  h1 span { color: var(--orange); }
  .en { color: var(--mute); font-size: .95rem; margin-top: 2px; }
  .msg { margin: 16px auto 0; max-width: 46ch; line-height: 1.55; color: #e2efff; }
  .msg small { display: block; margin-top: 8px; color: var(--mute); font-size: .86rem; line-height: 1.5; }
  dl {
    margin: 20px 0 0; text-align: left; border-radius: 12px; overflow: hidden;
    border: 1px solid rgba(125, 170, 250, .22); background: rgba(4, 10, 24, .5);
  }
  .row { display: grid; grid-template-columns: 108px 1fr; gap: 12px; padding: 10px 14px; }
  .row + .row { border-top: 1px solid rgba(125, 170, 250, .16); }
  dt { color: var(--mute); font-size: .74rem; text-transform: uppercase; letter-spacing: .08em; align-self: center; }
  dd { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .92rem; overflow-wrap: anywhere; }
  dd em { display: block; font-style: normal; color: var(--mute); font-size: .78rem; margin-top: 2px; }
  .actions { margin-top: 16px; display: flex; justify-content: center; }
  button {
    cursor: pointer; border: 1px solid rgba(34,211,238,.55); color: var(--orange); background: rgba(34,211,238,.08);
    padding: 9px 18px; border-radius: 999px; font-size: .9rem; font-weight: 600; transition: background .15s, transform .1s;
  }
  button:hover { background: rgba(34,211,238,.18); }
  button:active { transform: scale(.97); }
  footer { margin-top: 16px; font-size: .78rem; color: var(--mute); }

  .shield { display: block; width: 230px; height: 138px; margin: -2px auto 4px; overflow: visible; filter: drop-shadow(0 8px 22px rgba(34,211,238,.28)); }
  .shield .body { fill: url(#sg); stroke: rgba(125,211,252,.8); stroke-width: 3; animation: flash 8s infinite; }
  .shield .inner { fill: none; stroke: rgba(186,230,253,.28); stroke-width: 1.5; }
  .shield .seal { transform-origin: 100px 58px; animation: seal 8s infinite; }
  .shield .seal * { fill: none; stroke: rgba(125,211,252,.55); stroke-width: 2; stroke-linecap: round; }
  .shield .hole { fill: #06142e; stroke: #22d3ee; stroke-width: 1.5; animation: hole 8s infinite; }
  .shield .hit { fill: #22d3ee; opacity: 0; animation: hit 8s infinite; }
  .shield .key { transform-origin: 100px 58px; animation: key 8s infinite; }
  .shield .key * { fill: #22d3ee; stroke: none; }
  .shield .key .bow { fill: none; stroke: #22d3ee; stroke-width: 5; }
  .shield .glow { fill: none; stroke: #22d3ee; stroke-width: 2; opacity: 0; transform-origin: 100px 58px; animation: ring 8s infinite; }
  @keyframes key {
    0%, 8%   { transform: translateX(78px) rotate(0); opacity: 0; }
    12%      { opacity: 1; }
    32%      { transform: translateX(0) rotate(0); opacity: 1; }
    44%, 62% { transform: translateX(0) rotate(-65deg); opacity: 1; }
    72%      { transform: translateX(0) rotate(0); opacity: 1; }
    88%      { transform: translateX(78px) rotate(0); opacity: 1; }
    92%, 100% { transform: translateX(78px) rotate(0); opacity: 0; }
  }
  @keyframes seal { 0%, 42% { transform: rotate(0); } 54%, 92% { transform: rotate(90deg); } 100% { transform: rotate(0); } }
  @keyframes hit { 0%, 50%, 66%, 100% { opacity: 0; } 55%, 58% { opacity: .38; } }
  @keyframes hole { 0%, 50%, 100% { fill: #06142e; } 54%, 80% { fill: #0b3b66; } }
  @keyframes flash { 0%, 50%, 62%, 100% { stroke: rgba(125,211,252,.8); } 54%, 58% { stroke: #ffffff; } }
  @keyframes ring { 0%, 52% { opacity: 0; transform: scale(.6); } 55% { opacity: .9; transform: scale(1); } 68%, 100% { opacity: 0; transform: scale(3); } }
  @media (prefers-reduced-motion: reduce) {
    .shield .body, .shield .seal, .shield .key, .shield .glow, .shield .hole, .shield .hit { animation: none; }
    .shield .seal { transform: rotate(90deg); } .shield .key, .shield .glow { opacity: 0; }
  }
  @media (max-width: 480px) {
    .card { padding: 22px 16px 18px; border-radius: 16px; }
    .shield { width: 190px; height: 114px; }
    .row { grid-template-columns: 1fr; gap: 2px; }
  }
</style>
</head>
<body>
<canvas id="bg" aria-hidden="true"></canvas>
<main>
  <section class="card" role="alert">
    <svg class="shield" viewBox="0 0 200 120" aria-hidden="true">
      <defs><linearGradient id="sg" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#2f86e8"/><stop offset="1" stop-color="#0c356f"/></linearGradient></defs>
      <path class="body" d="M100 8 L140 22 V58 C140 84 122 102 100 112 C78 102 60 84 60 58 V22 Z"/>
      <path class="inner" d="M100 17 L132 28 V58 C132 79 117 94 100 103 C83 94 68 79 68 58 V28 Z"/>
      <path class="hit" d="M100 8 L140 22 V58 C140 84 122 102 100 112 C78 102 60 84 60 58 V22 Z"/>
      <g class="seal"><circle cx="100" cy="58" r="17" stroke-dasharray="26 11"/><path d="M100 36v-5M100 85v-5M78 58h-5M127 58h-5"/></g>
      <circle class="hole" cx="100" cy="58" r="6"/>
      <path class="hole" d="M98 60h4l2 13h-8z"/>
      <circle class="glow" cx="100" cy="58" r="22"/>
      <g class="key"><rect x="100" y="56" width="34" height="4.5" rx="2"/><rect x="118" y="60.5" width="4" height="7"/><rect x="127" y="60.5" width="4" height="5"/><circle class="bow" cx="143" cy="58" r="9"/></g>
    </svg>
    <h1>Acceso <span>bloqueado</span></h1>
    <p class="en">Access blocked</p>
    <p class="msg">
      Tu dirección IP figura en una lista de bloqueo de direcciones asociadas a actividad maliciosa (Data-Shield IPv4 Blocklist) y se te ha bloqueado el acceso a este sitio. El bloqueo se mantiene mientras la dirección siga en la lista y, en algunos casos, puede ser permanente.
      <small>Your IP address appears on a blocklist of addresses linked to malicious activity (Data-Shield IPv4 Blocklist) and access to this site has been blocked. The block lasts while the address stays on the list and may be permanent.
      If you think this is a mistake, contact the site administrator and share the details below.</small>
    </p>
    <dl id="details">
      <div class="row"><dt>IP</dt><dd><?= e($ip) ?></dd></div>
      <div class="row"><dt>Host</dt><dd><?= e($host) ?></dd></div>
      <div class="row"><dt>Reason</dt><dd><?= e($motivo) ?></dd></div>
      <div class="row"><dt>Ref</dt><dd><?= e($ref) ?></dd></div>
      <div class="row"><dt>Time</dt><dd><span id="t-utc"><?= e($hora) ?></span><em id="t-local"></em></dd></div>
    </dl>
    <div class="actions"><button type="button" id="copy">Copiar detalles · Copy details</button></div>
    <footer>Protegido con Data-Shield Blocklist · Protected with Data-Shield Blocklist</footer>
  </section>
</main>
<script nonce="<?= $nonce ?>">
(function () {
  // Local time next to the UTC time written by the server ("2026-12-18 02:12:00 UTC").
  try {
    var m = /^(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d) UTC$/.exec(document.getElementById('t-utc').textContent.trim());
    if (m) {
      var d = new Date(Date.UTC(+m[1], m[2] - 1, +m[3], +m[4], +m[5], +m[6]));
      document.getElementById('t-local').textContent = d.toLocaleString();
    }
  } catch (e) {}

  // Copy the details so the visitor can send them to the administrator.
  var btn = document.getElementById('copy');
  btn.addEventListener('click', function () {
    var rows = document.querySelectorAll('#details .row'), out = [];
    for (var i = 0; i < rows.length; i++) out.push(rows[i].children[0].textContent + ': ' + rows[i].children[1].firstChild.textContent);
    var text = out.join('\n'), done = function () { var o = btn.textContent; btn.textContent = 'Copiado · Copied'; setTimeout(function () { btn.textContent = o; }, 1600); };
    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done, function () {});
    else { var ta = document.createElement('textarea'); ta.value = text; document.body.appendChild(ta); ta.select(); try { document.execCommand('copy'); done(); } catch (e) {} document.body.removeChild(ta); }
  });

  // ---- Particle background: a padlock surrounded by particles that react to mouse and touch ----
  var cv = document.getElementById('bg'), ctx = cv.getContext('2d');
  var still = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches;
  var W = 0, H = 0, DPR = 1, parts = [], ptr = { x: -9999, y: -9999, on: false }, pulses = [], pad = 0, cx = 0, cy = 0, t0 = performance.now();
  var COLORS = ['59,130,246', '34,211,238', '255,255,255', '125,170,250'];

  function resize() {
    DPR = Math.min(window.devicePixelRatio || 1, 2);
    W = window.innerWidth; H = window.innerHeight;
    cv.width = W * DPR; cv.height = H * DPR; ctx.setTransform(DPR, 0, 0, DPR, 0, 0);
    cx = W / 2; cy = H * 0.52; pad = W < 600 ? Math.min(W * 0.95, H * 0.6) : Math.min(W, H) * 0.8;
    var n = Math.round(Math.min(160, Math.max(50, W * H / 9000)));
    parts = [];
    for (var i = 0; i < n; i++) {
      var orbit = i < n * 0.62;
      parts.push({
        x: Math.random() * W, y: Math.random() * H, vx: 0, vy: 0,
        r: 1 + Math.random() * 2.1, c: COLORS[(Math.random() * COLORS.length) | 0],
        orbit: orbit, a: Math.random() * 6.283, rad: pad * (0.52 + Math.random() * 0.5), sp: (0.05 + Math.random() * 0.12) * (Math.random() < .5 ? -1 : 1),
        ph: Math.random() * 6.283
      });
    }
    if (still) frame(performance.now());
  }

  function frame(now) {
    var time = now - t0, dt = Math.min(0.05, (now - (frame.last || now)) / 1000 || 0.016); frame.last = now;
    ctx.clearRect(0, 0, W, H);

    // expanding rings from taps / clicks
    for (var k = pulses.length - 1; k >= 0; k--) {
      var p = pulses[k]; p.r += 520 * dt; p.life -= dt * 1.5;
      if (p.life <= 0) { pulses.splice(k, 1); continue; }
      ctx.strokeStyle = 'rgba(34,211,238,' + (0.45 * p.life) + ')'; ctx.lineWidth = 2;
      ctx.beginPath(); ctx.arc(p.x, p.y, p.r, 0, 6.283); ctx.stroke();
    }

    var i, j, a, b, dx, dy, d, f;
    for (i = 0; i < parts.length; i++) {
      a = parts[i];
      if (!still) {
        if (a.orbit) {                       // spring towards a slowly turning ring around the padlock
          a.a += a.sp * dt;
          var tx = cx + Math.cos(a.a) * a.rad * 1.05, ty = cy + Math.sin(a.a) * a.rad * 0.8;
          a.vx += (tx - a.x) * 1.6 * dt; a.vy += (ty - a.y) * 1.6 * dt;
        } else {                             // free drifting dust
          a.vx += Math.cos(time / 2600 + a.ph) * 6 * dt; a.vy += Math.sin(time / 3100 + a.ph) * 6 * dt;
        }
        if (ptr.on) {                        // pointer pushes particles away
          dx = a.x - ptr.x; dy = a.y - ptr.y; d = Math.sqrt(dx * dx + dy * dy) || 1;
          if (d < 150) { f = (1 - d / 150) * 900 * dt; a.vx += dx / d * f; a.vy += dy / d * f; }
        }
        for (k = 0; k < pulses.length; k++) {  // taps / clicks send a shock wave
          dx = a.x - pulses[k].x; dy = a.y - pulses[k].y; d = Math.sqrt(dx * dx + dy * dy) || 1;
          if (Math.abs(d - pulses[k].r) < 40) { f = 1400 * dt * pulses[k].life; a.vx += dx / d * f; a.vy += dy / d * f; }
        }
        a.vx *= 0.93; a.vy *= 0.93; a.x += a.vx * dt * 60 * 0.12 + a.vx * dt; a.y += a.vy * dt * 60 * 0.12 + a.vy * dt;
        if (!a.orbit) { if (a.x < -10) a.x = W + 10; else if (a.x > W + 10) a.x = -10; if (a.y < -10) a.y = H + 10; else if (a.y > H + 10) a.y = -10; }
      }
    }

    // links between close particles and towards the pointer
    ctx.lineWidth = 1;
    for (i = 0; i < parts.length; i++) {
      a = parts[i];
      for (j = i + 1; j < parts.length; j++) {
        b = parts[j]; dx = a.x - b.x; dy = a.y - b.y; d = dx * dx + dy * dy;
        if (d < 8100) { ctx.strokeStyle = 'rgba(125,170,250,' + (0.22 * (1 - d / 8100)) + ')'; ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke(); }
      }
      if (ptr.on) {
        dx = a.x - ptr.x; dy = a.y - ptr.y; d = dx * dx + dy * dy;
        if (d < 28900) { ctx.strokeStyle = 'rgba(34,211,238,' + (0.5 * (1 - d / 28900)) + ')'; ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(ptr.x, ptr.y); ctx.stroke(); }
      }
    }
    for (i = 0; i < parts.length; i++) {
      a = parts[i]; ctx.fillStyle = 'rgba(' + a.c + ',' + (a.c === '255,255,255' ? 0.7 : 0.9) + ')';
      ctx.beginPath(); ctx.arc(a.x, a.y, a.r, 0, 6.283); ctx.fill();
    }
    if (!still && !document.hidden) requestAnimationFrame(frame);
  }

  function move(e) { ptr.x = e.clientX; ptr.y = e.clientY; ptr.on = true; }
  window.addEventListener('pointermove', move, { passive: true });
  window.addEventListener('pointerdown', function (e) { move(e); pulses.push({ x: e.clientX, y: e.clientY, r: 0, life: 1 }); }, { passive: true });
  window.addEventListener('pointerup', function (e) { if (e.pointerType !== 'mouse') ptr.on = false; }, { passive: true });
  window.addEventListener('pointercancel', function () { ptr.on = false; }, { passive: true });
  document.addEventListener('mouseleave', function () { ptr.on = false; });
  window.addEventListener('resize', resize);
  document.addEventListener('visibilitychange', function () { if (!document.hidden && !still) { frame.last = 0; requestAnimationFrame(frame); } });
  resize();
  if (!still) requestAnimationFrame(frame);
})();
</script>
</body>
</html>
