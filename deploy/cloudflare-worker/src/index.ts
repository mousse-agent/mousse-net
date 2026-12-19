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
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname !== `/${env.FRONT_PATH}`) {
      return new Response("not found\n", { status: 404 });
    }
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return new Response("expected a WebSocket upgrade\n", { status: 426 });
    }
    const pair = new WebSocketPair();
    const client = pair[0];
    const ws = pair[1];
    // Binary messages as ArrayBuffer (newer compatibility dates give Blob).
    ws.binaryType = "arraybuffer";
    ws.accept();

    const socket = connect({ hostname: env.RELAY_HOST, port: Number(env.RELAY_PORT) });
    const writer = socket.writable.getWriter();
    let done = false;
    const end = (code: number) => {
      if (done) return;
      done = true;
      try { ws.close(code); } catch { /* already closed */ }
      socket.close().catch(() => {});
    };

    ws.addEventListener("message", (event) => {
      if (typeof event.data === "string") {
        end(1003);
        return;
      }
      writer.write(new Uint8Array(event.data as ArrayBuffer)).catch(() => end(1011));
    });
    ws.addEventListener("close", () => end(1000));
    ws.addEventListener("error", () => end(1011));

    socket.readable
      .pipeTo(
        new WritableStream<Uint8Array>({
          write(chunk) {
            ws.send(chunk);
          },
        }),
      )
      .then(() => end(1000), () => end(1011));

    return new Response(null, { status: 101, webSocket: client });
  },
};
