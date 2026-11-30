# Mousse app session, protocol 1

This is the caller-facing application layer over an authenticated [Mousse Net
session](wire.md). The reference host is desktop Mousse at
[mousse@2a1a885](https://github.com/mousse-agent/mousse/tree/2a1a8859542f5f045f3830dcd7f4c78ee35da2e2/src/mms/netEngine/session).
The phone opens streams on an existing connection. The host authorizes requests
using the authenticated caller and its grant.

## Framing and hello

Each message is a four-byte unsigned big-endian JSON byte count, followed by
that many UTF-8 bytes of JSON, followed by binary parts in order. The JSON is an
object with string `t` and optional `parts`, an array of nonnegative safe
integer byte counts. The total including the prefix is at most 65,536 bytes by
default. Reads can split a message or contain several messages. The desktop
resets the stream with `bad_message` if framing fails.

Open `mousse.hello` and send
`{"t":"hello","proto":1,"name":"Phone","features":["one-way"],"deviceKind":"phone"}`.
The reply has `t: "hello"`, `proto: 1`, the host's `name` and `features`, and
optionally `role`, the grant role supplied by the host helper. The role is
informational for the caller. The host accepts only the literal `phone` as a
device-kind hint. `one-way` means pairing back is unnecessary. Ignore unknown
features. `access-ask` advertises the desktop's optional reverse-access exchange.

App `proto` is separate from the wire major and minor. A protocol-1 caller
sends 1 and requires 1 in the reply. The current host always responds with 1 and
does not reject a different request `proto`. Routed method versions are
advertised by `net.info` under `routed`. Optional request keys can depend on the
advertised method version. Compatibility of the underlying transport follows
the wire spec independently.

## RPC and errors

Open one `mousse.rpc` stream per call. Send
`{"t":"call","id":"rpc_…","method":"routed.threads.list","params":{},"deadline":5000}`.
The deadline is a positive integer number of milliseconds, at most 86,400,000
by default. The call may include string `idem`. The reply is
`{"t":"result","result":…}` or `{"t":"error","error":{"code":"…","reason":"…"}}`,
followed by FIN. A handler can send `{t:"progress",data:…}` before the final reply. `reason` is optional and intended for machine use. Bot calls
use `mousse.botrpc`; crossing the bot and thread lanes returns `forbidden`.

After a disconnect, use `result.get` on a fresh stream with the original `id`
and a new relative deadline. Disconnect alone does not cancel a running call.
Explicit `cancel` uses the same fields and returns a null result on success.
Preserve the original send identity on retries. An uncertain result does not
justify issuing another write under a new ID.

The fixed wire error discriminator is `error.code`, from desktop
[`NET_ERRORS`](https://github.com/mousse-agent/mousse/blob/2a1a8859542f5f045f3830dcd7f4c78ee35da2e2/src/shared/net/errors.ts).
Common codes are `bad_request`, `too_large`, `forbidden`, `stream_unknown`,
`snapshot_required`, `peer_offline` and `internal`. Unrecognized exceptions
are sent as `internal`. Subscriptions that were created can end with
`{"t":"end","error":{"code":"…"}}`. Stream resets are separate from these
messages. Routed methods wrap their domain reply inside `result` as
`{ok:true,result:…}` or `{ok:false,error:{code,message,details?}}`. Domain codes
and text come from the owning service.

## Lists and threads

Call `routed.stream.open` with `{kind:"lists"}` or
`{kind:"thread",threadId:…}`. The result gives `descriptor`, `subject`,
`kind` and `head:{epoch,seq}`. The subject is the owner-side ID carried in
record bodies (`mousse:lists` for lists). When the host lacks the lists
stream, poll
`routed.projects.list` and `routed.threads.list` for their respective arrays.
Polling supplies neither live activity nor chat status. A permission refusal
is distinct from an unsupported stream.

Open `mousse.sub` and send `{t:"subscribe",stream,after:{epoch,seq}}`
using the descriptor's stream ID and the last installed cursor. Only
nonnegative safe integers are valid cursor components. The host sends
`subscribed` with `head` and `replayThrough`, zero or more `records`, then
`caughtUp`. Further `records` arrive as the stream grows. A stale cursor
produces `snapshotRequired` with the current `head`. Request `snapshot.get`
on the same stream, collect `snapshot` pages at their common `target` until
`done:true`, install them, then subscribe from that target. Each entry in a
page's `records` array provides `epoch`, `seq`, and `recvTs`. Two parts per
entry carry the signed event envelope bytes then its signature, in entry
order. Verify the detached Ed25519 signature over the exact envelope bytes
before applying or caching. Bot streams use `mousse.botsub`.

The signed envelopes for a display snapshot are
`thread.snapshot.begin` ({threadId,snapshot,totalBytes,chunks,sha256}),
followed by `thread.snapshot.chunk` ({threadId,snapshot,index,data}) and
`thread.snapshot.end` ({threadId,snapshot,sha256}). Assemble the base64url
chunks by zero-based index, check the total length and base64url SHA-256,
then decode the JSON. The desktop caps display snapshots at 32 MiB.
Durable updates use `thread.event` with body `{threadId,type,data}`.
Live thread deltas carry this same body in the frame's `data`.

A lists snapshot has `kind:"mousse.lists"`, `version:1`, and `projects`,
`threads`, `status`, and `chats`. A thread snapshot carries `thread`,
`messages`, `queue`, `pendingQuestions`, `activeTurn` and optional
`turnState` and `earlier`. The thread stream starts with the newest window
(up to 200 messages). Use `routed.thread.messages` with `threadId`, `before`
and `limit` to read older messages. Return the `before` cursor exactly as supplied by the host. Keep owner IDs and merge by message ID.
An `earlier` cursor indicates older history. A transcript sync with
`partial:true` updates only its supplied rows. An oversized routed reply
can return `{ok:true,paged:{id,bytes,pages,sha256}}`. Fetch zero-based
indexes using `routed.page` with `{id,index}`, concatenate the decoded
base64 `data` in order, and verify the length and hex SHA-256 before
decoding the original JSON reply.

A delivered `thread.message` or `thread.message-updated` carries `message`
and replaces the row with that ID or inserts it. `thread.messages` carries
`messages` and can explicitly replace the transcript with `replace:true`.
`queue.updated` carries `items` and `questions.updated` carries `pending`.
Turn lifecycle and metadata events refresh their corresponding fields. Live
`delta` messages carry `data` and optional `key` outside the durable cursor.
On a gap or failed append, reacquire the authoritative snapshot. Close private
stream allocations with `routed.stream.close` using the same target parameters.
Send `{t:"unsubscribe"}` to end just the subscription.

## Send and human input

Send text via `routed.orchestrator.send` with `threadId`, `content` and a
stable `clientRequestId`. The reply acknowledges admission. Turn progress and
output arrive through the thread stream.

For hosts advertising `send.open`, call `routed.send.open` with a stable
`send` ID (`snd_…`), the unprefixed routed method name (such as `orchestrator.send`) and ordered `items` describing each value's
size (`size`) and blob ID (`blob`). The owner returns the send's state (`receiving`, `complete`
or `accepted`) and staged IDs with received offsets. Changing the manifest
for the same send is refused. On `mousse.put`, send
`{t:"stage.put",stage,offset,bytes}`, then `bytes` messages with one binary
part each, then `commit`. A `held` message reports `received`.
A successful commit returns `stored`. Use staged IDs
in `stagedValues` on the final call. Reopen the same manifest to find the
durable offset after a drop. Read a permitted blob on `mousse.blob` with
`{t:"get",stream,blob}`. The host sends `blob` with byte count, then
`bytes` messages, then `done`.

Read pending questions from the thread state or
`routed.orchestrator.pendingQuestions` and use
`routed.orchestrator.answerQuestions` with `threadId`, `requestId`, and
`answers`. The answer map is keyed by question ID. The same method settles run
approval prompts. Use the choices supplied with the prompt. The owner
checks whether the request is still pending and whether the caller may
settle it.
Approval history is available through `routed.threads.approvalRequests`.
The supported action names, payload keys, and versions are listed in the
desktop [routed method table](https://github.com/mousse-agent/mousse/blob/2a1a8859542f5f045f3830dcd7f4c78ee35da2e2/src/shared/bridge/routed.ts).
Provider-specific question and approval content is passed through that API.

## Vectors

[`vectors/app-session/session.json`](vectors/app-session/session.json) contains
hand-authored exchanges at the application stream boundary. `steps` are
ordered caller and host messages. `partsHex` contains binary parts in order.
`publishDelta` is a fixture action that drives the host and is never sent
on the wire. The RPC results use a stub domain service. They illustrate framing and dispatch without specifying the full domain response schemas.
A `reset` case supplies a raw JSON header with a valid length prefix and
expects a transport reset. Stubbed store records exercise framing only.
