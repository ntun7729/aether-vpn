// Lightweight edge sync gateway for real-time collaborative notes.

const TURBO_SUFFIXES = [
  "/p",
  "/helix",
  "/h2",
  "/h3",
  "/quic",
  "/xhttp",
  "/grpc",
  "/rpc",
  "/wsh2",
  "/asset",
  "/media",
  "/range",
  "/cfg",
];

const POST_BURST_SUFFIXES = ["/pulse", "/doh"];

const DEFAULT_PREFIXES = [
  "/ws/sync",
  "/api/v2/events",
  "/cdn/assets/sync",
  "/v1/telemetry/batch",
  "/v1/chat/stream",
  "/graphql",
  "/v2/sync/delta",
  "/api/v1/rum",
  "/player/heartbeat",
];

const MAX_POST_BYTES = 4 * 1024 * 1024;
const ORIGIN_TIMEOUT_MS = 8000;
const ORIGIN_COOLDOWN_MS = 30000;

// In-isolate smart multi-origin health cache: puts healthy origins first so dead backends
// are skipped instantly without waiting 8s per request, while keeping them as last-resort fallback.
const originCooldownUntil = new Map();

function orderOriginsByHealth(origins) {
  if (origins.length <= 1) return origins;
  const now = Date.now();
  const healthy = [];
  const cooling = [];
  for (const orig of origins) {
    const until = originCooldownUntil.get(orig) || 0;
    if (until > now) {
      cooling.push(orig);
    } else {
      if (until > 0) originCooldownUntil.delete(orig);
      healthy.push(orig);
    }
  }
  return healthy.concat(cooling);
}

const TOTP_ROUTE_RE =
  /^\/(?:v3\/cdn\/[0-9a-f]{12}\/chunk|api\/v2\/metrics\/[0-9a-f]{12}|assets\/js\/[0-9a-f]{12}\.mjs|static\/media\/[0-9a-f]{12}\.m4s)(?:\/(?:p|helix|h2|h3|quic|xhttp|grpc|rpc|wsh2|asset|media|range|pulse|doh|cfg))?$/;

function isAllowedRoute(pathname, env) {
  if (pathname === "/aether.v1.SyncService/Tunnel" || pathname === "/telemetry.v2.EventIngest/Stream") return true;
  if (TOTP_ROUTE_RE.test(pathname)) return true;
  const prefixes = [...DEFAULT_PREFIXES];
  if (env && env.SYNC_ROUTE) {
    for (const raw of String(env.SYNC_ROUTE).split(",")) {
      const p = raw.trim().replace(/\/+$/, "");
      if (p.startsWith("/")) prefixes.push(p);
    }
  }
  return prefixes.some((base) => pathname === base || pathname.startsWith(base + "/"));
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/health") {
      return new Response(JSON.stringify({ status: "ok" }), {
        headers: { "content-type": "application/json", "cache-control": "no-store" },
      });
    }

    const isRealtime = (request.headers.get("Upgrade") || "").toLowerCase() === "websocket";
    const isGetOrPost = request.method === "GET" || request.method === "POST";
    const allowed = isAllowedRoute(url.pathname, env);
    const isTurbo = allowed && isGetOrPost && TURBO_SUFFIXES.some((sfx) => url.pathname.endsWith(sfx));
    const isPostBurst =
      allowed && request.method === "POST" && POST_BURST_SUFFIXES.some((sfx) => url.pathname.endsWith(sfx));
    const isGrpcDefault =
      (url.pathname === "/aether.v1.SyncService/Tunnel" || url.pathname === "/telemetry.v2.EventIngest/Stream") &&
      isGetOrPost;

    if ((allowed && isRealtime) || isTurbo || isPostBurst || isGrpcDefault) {
      const rawOrigins = (env.ORIGIN_POOL || "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);

      if (rawOrigins.length === 0) {
        return new Response("", { status: 503 });
      }
      const origins = orderOriginsByHealth(rawOrigins);

      const isCfgPost = request.method === "POST" && url.pathname.endsWith("/cfg");
      let bufferedBody;
      if (request.method === "POST") {
        const clHeader = request.headers.get("Content-Length");
        const cl = clHeader ? parseInt(clHeader, 10) : NaN;
        if (Number.isFinite(cl) && cl > MAX_POST_BYTES) {
          return new Response("", { status: 413 });
        }
        // Buffer when multi-origin failover/fan-out OR when Content-Length is absent (chunked POST size cap)
        if (origins.length > 1 || !Number.isFinite(cl)) {
          const buf = await request.arrayBuffer();
          if (buf.byteLength > MAX_POST_BYTES) {
            return new Response("", { status: 413 });
          }
          bufferedBody = buf;
        }
      }

      // Fan-out config sync POSTs to every configured origin so secondary origins stay in sync
      if (isCfgPost && origins.length > 1) {
        const results = await Promise.all(
          origins.map(async (originBase) => {
            const ac = new AbortController();
            const timer = setTimeout(() => ac.abort(), ORIGIN_TIMEOUT_MS);
            try {
              const target = new URL(url.pathname + url.search, originBase);
              const headers = new Headers(request.headers);
              headers.set("Host", target.host);
              const resp = await fetch(target.toString(), {
                method: "POST",
                headers,
                body: bufferedBody,
                redirect: "manual",
                cf: { cacheEverything: false, cacheTtl: -1 },
                signal: ac.signal,
              });
              clearTimeout(timer);
              if (resp.status < 500) {
                originCooldownUntil.delete(originBase);
              } else {
                originCooldownUntil.set(originBase, Date.now() + ORIGIN_COOLDOWN_MS);
              }
              return resp;
            } catch (_) {
              clearTimeout(timer);
              originCooldownUntil.set(originBase, Date.now() + ORIGIN_COOLDOWN_MS);
              return null;
            }
          })
        );
        const okResp = results.find((r) => r && r.status < 500);
        for (const r of results) {
          if (r && r !== okResp && r.body) {
            try {
              await r.body.cancel();
            } catch (_) {}
          }
        }
        if (okResp) {
          return okResp;
        }
        return new Response("", { status: 502 });
      }

      for (let i = 0; i < origins.length; i++) {
        const originBase = origins[i];
        const ac = new AbortController();
        const timer = setTimeout(() => ac.abort(), ORIGIN_TIMEOUT_MS);
        try {
          const target = new URL(url.pathname + url.search, originBase);
          const headers = new Headers(request.headers);
          headers.set("Host", target.host);
          const resp = await fetch(target.toString(), {
            method: request.method,
            headers,
            body: request.method === "POST" ? (bufferedBody ?? request.body) : undefined,
            redirect: "manual",
            cf: { cacheEverything: false, cacheTtl: -1 },
            signal: ac.signal,
          });
          clearTimeout(timer);

          if (isRealtime && resp.status === 101 && resp.webSocket) {
            originCooldownUntil.delete(originBase);
            return resp;
          }
          // Return non-5xx origin responses directly (including Railway's 200 OK Honey-Trap decoy on bad TOTP WS probes)
          // without marking healthy origins down or creating a probing oracle!
          if (resp.status < 500) {
            originCooldownUntil.delete(originBase);
            return resp;
          }
          originCooldownUntil.set(originBase, Date.now() + ORIGIN_COOLDOWN_MS);
          if (resp.body) {
            try {
              await resp.body.cancel();
            } catch (_) {}
          }
        } catch (_) {
          clearTimeout(timer);
          originCooldownUntil.set(originBase, Date.now() + ORIGIN_COOLDOWN_MS);
        }
      }
      return new Response("", { status: 502 });
    }

    return new Response(
      `<!doctype html><html><head><title>Note Sync</title></head><body><h1>Note Sync</h1><p>Service Ready</p></body></html>`,
      { headers: { "content-type": "text/html; charset=utf-8" } }
    );
  },
};
