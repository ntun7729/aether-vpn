// Lightweight edge sync gateway for real-time collaborative notes (WS, Turbo-Duplex HTTP/2+3, Range, RPC, Media, DoH).

const TURBO_SUFFIXES = [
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
];

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/health") {
      return new Response(JSON.stringify({ status: "ok", version: "6.2.0" }), {
        headers: { "content-type": "application/json" },
      });
    }

    const isRealtime = (request.headers.get("Upgrade") || "").toLowerCase() === "websocket";
    const isGetOrPost = request.method === "GET" || request.method === "POST";
    const isTurbo = isGetOrPost && TURBO_SUFFIXES.some((sfx) => url.pathname.endsWith(sfx));
    const isPostBurst =
      request.method === "POST" && (url.pathname.endsWith("/pulse") || url.pathname.endsWith("/doh"));
    const isGrpcDefault = url.pathname === "/aether.v1.SyncService/Tunnel" && isGetOrPost;

    if ((url.pathname !== "/" && isRealtime) || isTurbo || isPostBurst || isGrpcDefault) {
      const origins = (env.ORIGIN_POOL || "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);

      if (origins.length === 0) {
        return new Response("Origin not configured", { status: 503 });
      }

      const bufferedBody =
        request.method === "POST" && origins.length > 1
          ? await request.arrayBuffer()
          : undefined;

      let lastErr = null;
      for (const originBase of origins) {
        try {
          const target = new URL(url.pathname + url.search, originBase);
          const headers = new Headers(request.headers);
          headers.set("Host", target.host);
          const resp = await fetch(target.toString(), {
            method: request.method,
            headers,
            body: request.method === "POST" ? (bufferedBody ?? request.body) : undefined,
          });
          if (isRealtime && resp.status === 101 && resp.webSocket) {
            return resp;
          }
          // Accepts 200 OK, 204 No Content (idle burst / uplink ack), and 206 Partial Content (Aether-Range)
          if (!isRealtime && (resp.ok || resp.status === 204 || resp.status === 206)) {
            return resp;
          }
          lastErr = `HTTP ${resp.status}`;
          if (resp.body) {
            try {
              await resp.body.cancel();
            } catch (_) {}
          }
        } catch (err) {
          lastErr = String(err);
        }
      }
      return new Response(`Origin unavailable: ${lastErr}`, { status: 502 });
    }

    return new Response(
      `<!doctype html><html><head><title>Note Sync</title></head><body><h1>Note Sync</h1><p>Service Ready</p></body></html>`,
      { headers: { "content-type": "text/html; charset=utf-8" } }
    );
  },
};
