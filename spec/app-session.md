# Mousse app session, protocol 1

This is the caller-facing application layer over an authenticated [Mousse Net
session](wire.md). The reference host is desktop Mousse at
[mousse@7143f92](https://github.com/mousse-agent/mousse/tree/7143f92e998fbf8b2907c95c98422c2b00177d88/src/mms/netEngine/session).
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
[`NET_ERRORS`](https://github.com/mousse-agent/mousse/blob/7143f92e998fbf8b2907c95c98422c2b00177d88/src/shared/net/errors.ts).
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
order. Apply the paired record trust rule below. Bot streams use `mousse.botsub`.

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
`turnState` and `earlier`. The thread stream starts with the newest window. Use `routed.thread.messages` with `threadId`, `before`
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
On a gap, reacquire the authoritative snapshot. Close private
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
desktop [routed method table](https://github.com/mousse-agent/mousse/blob/7143f92e998fbf8b2907c95c98422c2b00177d88/src/shared/bridge/routed.ts).
Provider-specific question and approval content is passed through that API.


## Phone interoperability rules

### Discovery and access

There is no lists feature in `mousse.hello`. Call `net.info` with `{}` on
`mousse.rpc`. Its `routed` map uses unprefixed method names and integer
versions. Use `routed["stream.open"]` to discover the lists stream. If a
successful discovery reply lacks that entry, use the polling calls above.
Once support is advertised, a refusal to open the stream is a refusal.
Surface it without attempting polling as an alternative route to the data.
An older host can also return `forbidden` for an unknown method, so a refusal
alone cannot establish that an advertised feature is missing.

### Record trust

The desktop signs the exact record envelope bytes with its Ed25519 node key.
The paired caller gets no binding for that signing key in this protocol.
Accept records only on the live, pinned connection to the stream's owner,
after checking the stream is bound to that pairing. Apply that check to
snapshot and replay records alike. The signature bytes still occupy their
part of the frame. Binding the signing key to the pairing remains open. The wire identity signer only accepts
[typed records](wire.md#41-identity-key).
Continue checking the snapshot subject, length and digest before installation.

### Subscription cursors and rows

Start a new stream in the positive epoch returned by the host. When starting
with no installed rows, use that epoch and sequence zero to request history,
and honor any snapshot requirement. Use a saved cursor only for state that
was actually installed. In particular, the head from open describes the
owner's state and is not evidence that the caller has installed it.

The phone's transcript window uses an 8 MiB message budget and can contain
more than 200 rows. The 200-row limit applies to the private desktop
transcript window. The outer signed snapshot still has its own size cap.
A growing message on the phone stream sends the whole projected row. Replace
by message ID. Base-relative text appends are an optimization of the local GUI
protocol and are not a phone stream update form.

### Admissions and attachments

Keep the same `clientRequestId` for one logical send, even across reconnects.
After a lost reply, `result.get` queries the original RPC ID, while
`routed.orchestrator.sendAccepted` takes `{threadId,clientRequestId}` and
returns `{accepted:boolean}` inside the routed success envelope. This checks
the durable send receipt for that thread. A negative lookup does not by itself
prove that an in-flight send cannot still be admitted. A send can enter the
queue while a turn is active. Observe queue and turn events for delivery state.

For a thread send, the staged keys are `content` and `images`. A staged
value contains the JSON encoding of the value it replaces. Bot file attachments
use the separate flow below.

A host that takes other files on a thread send advertises `threadFiles` in
`net.info`: `{v:1,maxFiles,maxBytes,extensions}`, where `maxBytes` bounds all of
one message's files together before base64 and `extensions` lists the accepted
lower-case extensions without the dot. It requires
`routed["orchestrator.send"]` 11 or later (`routed["queue.enqueue"]` 4 or later
for a queued message). Send them as `files:[{name,data}]`, with `data` as
base64, either inline or as a third staged key `files` on the same send. The
host checks each file's extension and first bytes, refuses the message as a
whole with `file_unsupported` or `file_too_large`, and otherwise keeps the files
on the host and names them in the message text as an
`[Attached files: name (path), ...]` line. Without `threadFiles`, send images
only: an older host refuses `files` with `bad_request`. Any other key, such as
`attachments`, is still refused. A device without chat access cannot send
files. With `routed["thread.attachedFile"]`, a device that can read the thread
reads such a file back with `{threadId,path,offset?}` in pages of at most
40 KiB, shaped like `bots.chat.file`.

### Bots

Discover versions in `net.info.bots`. Open the device's bots feed with
`bridge.bots.open` or a bot's chat stream with `bridge.bot.open` and
`{botId}`. Make bot calls on `mousse.botrpc` and subscribe on
`mousse.botsub`. The owner controls which device may reach which bot and
at what access level. `bots.chat.send` requires Use access or higher and
takes `{botId,text,clientRequestId}`. Reuse the ID when retrying the same
message.

A paired device with Use access to the bot can call `bots.chat.file` with
`{botId,path:"face.png"}` once the owner has saved the picture. The reply
contains `name`, `mime`, `size`, `offset`, `dataB64`, and `image:true`
for a PNG. Read at most 40 KiB per page and advance the optional byte
`offset` by the decoded length until reaching `size`. A missing file gives
`stream_unknown`, with reason `bot_unavailable` on a recognized phone.

When the host advertises `bots.send.open` and `bots.chat.send` version 2
or later, open `bots.send.open` with `{botId,send,items}`, where the
ordered items contain `blob` and `size`. Upload the returned stages over
`mousse.put`, then submit all of them in `bots.chat.send` as
`sent:[{stage,name}]`. The stages must belong to this device, send and bot.
A call cannot combine `sent` with the older `staged` attachment form.

### Pending input and revisions

Pending records carry `requestId`, questions and, for an approval, approval
metadata such as `answerPath`. The answer map can carry an approval's offered
rejection choice as well as its allow choice. A recorded rejection is a
successfully settled answer. A caller that loses a race can receive
`{ok:false,reason:"already_answered",answeredBy?,decision?}` inside the
routed success envelope. Cancellation can include `reason:"cancelled"` and
`cancelReason`. Other failed settlements can return just `{ok:false}`.
First accepted answer wins across devices. The owner's approval policy and
device permission ceiling constrain what the caller can authorize.

Include the displayed `runId` when sending Stop (`routed.orchestrator.abort`)
or Steer (`routed.orchestrator.steer`), so a stale action cannot affect a
replacement run. Both methods take an optional `runId`. Observe the action's reply and subsequent turn state.

The model catalog revision is the opaque `models` string on private lists
that supply it. Refresh the catalog when it changes. Thread settings have
a separate numeric `settingsRevision`. Pass it as `ifRevision` when the host advertises
`routed.threads.setModel` version 2 or later or
`routed.threads.setPermissionMode` version 3 or later. A stale
revision is refused with `thread_settings_changed`. Never silently strip
the guard to retry a stale edit.

## Vectors

[`vectors/app-session/session.json`](vectors/app-session/session.json) contains
hand-authored exchanges at the application stream boundary. `steps` are
ordered caller and host messages. `partsHex` contains binary parts in order.
`publishDelta` is a fixture action that drives the host and is never sent
on the wire. The RPC results use a stub domain service. They illustrate framing and dispatch without specifying the full domain response schemas.
A `reset` case supplies a raw JSON header with a valid length prefix and
expects a transport reset. Stubbed store records exercise framing only.
