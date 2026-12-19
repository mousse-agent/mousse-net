// A WebSocket front for a Mousse relay (spec relay.md 16).
//
// It pipes the payload of each binary WebSocket message to the relay's TCP
// port and the relay's bytes back as binary messages. The relay's own TLS,
// pinned by the client to the relay id, runs inside, so this Worker only
// ever sees ciphertext. It does no work per byte: one write per message,
// one send per chunk read.

import { connect } from "cloudflare:sockets";

export interface Env {
  /** The relay's host name or IP. */
  RELAY_HOST: string;
  /** The relay's TCP port. */
  RELAY_PORT: string;
  /** The path segment clients use: `wss://<worker host>/<FRONT_PATH>`. */
  FRONT_PATH: string;
  /** Optional Plus API host name or IP served at `/plus`. */
  PLUS_HOST?: string;
  /** Optional Plus API TCP port (defaults to 443 when `PLUS_HOST` is set). */
  PLUS_PORT?: string;
}

/** Most client bytes queued toward the relay before the link is closed. */
const PENDING_MAX = 2 * 1024 * 1024;

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    let host: string;
    let portRaw: string;
    let label: string;
    const plusHost = env.PLUS_HOST?.trim();
    if (url.pathname === `/${env.FRONT_PATH}`) {
      host = env.RELAY_HOST;
      portRaw = env.RELAY_PORT;
      label = "relay";
    } else if (url.pathname === "/plus" && plusHost) {
      host = plusHost;
      portRaw = env.PLUS_PORT?.trim() || "443";
      label = "plus";
    } else {
      return new Response("not found\n", { status: 404 });
    }
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return new Response("expected a WebSocket upgrade\n", { status: 426 });
    }
    const port = Number(portRaw);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return new Response(`${label} port not set\n`, { status: 500 });
    }
    let socket: Socket;
    try {
      socket = connect({ hostname: host, port });
    } catch {
      return new Response(`${label} unreachable\n`, { status: 502 });
    }

    const pair = new WebSocketPair();
    const client = pair[0];
    const ws = pair[1];
    // Binary messages as ArrayBuffer (newer compatibility dates give Blob).
    ws.binaryType = "arraybuffer";
    ws.accept();

    const writer = socket.writable.getWriter();
    let done = false;
    let pending = 0;
    let last: Promise<void> = Promise.resolve();
    const end = (code: number) => {
      if (done) return;
      done = true;
      try { ws.close(code); } catch { /* already closed */ }
      socket.close().catch(() => {});
    };

    ws.addEventListener("message", (event) => {
      if (done) return;
      if (typeof event.data === "string") {
        end(1003);
        return;
      }
      const bytes = new Uint8Array(event.data as ArrayBuffer);
      pending += bytes.byteLength;
      // The relay is not taking bytes as fast as the client sends: give up
      // rather than queue without bound.
      if (pending > PENDING_MAX) {
        end(1008);
        return;
      }
      last = writer.write(bytes).then(
        () => { pending -= bytes.byteLength; },
        () => end(1011),
      );
    });
    // A clean close: flush what was queued, then end the TCP side.
    ws.addEventListener("close", () => {
      if (done) return;
      done = true;
      last.then(() => writer.close()).catch(() => {}).finally(() => socket.close().catch(() => {}));
    });
    ws.addEventListener("error", () => end(1011));

    // Relay to client. A WebSocket in Workers has no send-side backpressure,
    // so this relies on the runtime's send buffer.
    (async () => {
      const reader = socket.readable.getReader();
      try {
        for (;;) {
          const { value, done: eof } = await reader.read();
          if (eof) break;
          ws.send(value);
        }
        end(1000);
      } catch {
        end(1011);
      }
    })();

    return new Response(null, { status: 101, webSocket: client });
  },
};
