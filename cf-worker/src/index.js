// Lightweight edge sync gateway for real-time collaborative notes (WS, split/batch HTTP, RPC).

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/health") {
      return new Response(JSON.stringify({ status: "ok" }), {
        headers: { "content-type": "application/json" },
      });
    }

    const isRealtime = (request.headers.get("Upgrade") || "").toLowerCase() === "websocket";
    const isBatch = (url.pathname.endsWith("/h2") || url.pathname.endsWith("/h3")) && (request.method === "GET" || request.method === "POST");
    const isSplit = url.pathname.endsWith("/xhttp") && (request.method === "GET" || request.method === "POST");
    const isStream = url.pathname.endsWith("/sse") && (request.method === "GET" || request.method === "POST");
    const isMedia = url.pathname.endsWith("/media") && (request.method === "GET" || request.method === "POST");
    const isPoll = url.pathname.endsWith("/pulse") && request.method === "POST";
    const isRpc =
      (url.pathname === "/aether.v1.SyncService/Tunnel" || url.pathname.endsWith("/grpc")) &&
      (request.method === "GET" || request.method === "POST");

    if ((url.pathname !== "/" && isRealtime) || isBatch || isSplit || isStream || isMedia || isPoll || isRpc) {
      const origins = (env.ORIGIN_POOL || "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);

      if (origins.length === 0) {
        return new Response("Origin not configured", { status: 503 });
      }

      // Buffer POST body only when multiple failover origins exist (single-use ReadableStream protection)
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
          if (!isRealtime && resp.ok) {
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
