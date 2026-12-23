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

What a caller shows of a host is a live view: the state of one subject once, then only what changed. The
host keeps it in memory. Nothing of it is signed or stored.

Open `mousse.sub` and send `{"t":"view","kind":"lists"}` for the projects, threads and chats, or
`{"t":"view","kind":"thread","threadId":"…"}` for one thread. A terminal is `kind:"terminal"` with
`ptyId` and the `threadId` it belongs to (a bot's: `botId`). Each kind takes its own ids and no others.
Close the stream to stop following. One stream carries one view.

The host answers with batches. A batch is one or more `batch` messages with the same `run` and `seq`, each
with one binary part of at most 48 KiB. All but the last carry `more:true`. The parts joined are UTF-8 JSON,
at most 32 MiB:

- with `full:true`, the whole state, which replaces what the caller holds;
- otherwise an array of `{type,data}`, applied in order to what the caller holds. It can be empty.

Apply a batch whole or not at all. The caller then has everything up to `run` and `seq`. To go on after a
drop, or on a better path, open the view again with `"after":{"run":"…","seq":…}` from the last batch
applied. The host sends what changed since, or the whole state when `run` is not its own or it no longer
holds that far back. Leave out a batch with the same `run` and a lower `seq` than the caller holds. After a
batch that cannot be applied, open the view again without `after`. The first batch is always sent, so an
empty one says nothing was missed.

Changes with the same subject replace each other while the caller is behind: a growing reply arrives as its
whole message, the newest one only. One batch is on its way at a time.

`{"t":"notice","type":"…"}` carries its JSON in parts the same way. A notice tells of something that
happened (a subagent started, the list of tasks changed) and leaves no trace in the state, so one missed is
not sent again. After a whole state, or after having been away, read again what the notices are about.

`{"t":"end","error":{"code":"…"}}` closes a view the host does not let the caller follow, or no longer does.
`stream_unknown` is also the answer for a thread that is private or does not exist. The host checks access
when the view opens and before every batch and notice.

The state of the lists is `{projects,threads,chats,bots,models?,devices?}`. Its changes are `lists.thread`
(`{id,thread?}`, without `thread` when the thread left the lists), and `lists.projects`, `lists.chats`,
`lists.bots`, `lists.models` and `lists.devices`, each with that part whole. Threads archived for more than
30 days are not in it, nor is any thread below one.

The state of a thread carries `thread`, `messages`, `queue`, `pendingQuestions`, `activeTurn` and optional
`turnState` and `earlier`. It starts with the newest window. Use `routed.thread.messages` with `threadId`,
`before` and `limit` to read older messages. Return the `before` cursor exactly as supplied by the host. Keep
owner IDs and merge by message ID.
An `earlier` cursor indicates older history. A transcript sync with
`partial:true` updates only its supplied rows. An oversized routed reply
can return `{ok:true,paged:{id,bytes,pages,sha256}}`. Fetch zero-based
indexes using `routed.page` with `{id,index}`, concatenate the decoded
base64 `data` in order, and verify the length and hex SHA-256 before
decoding the original JSON reply.

A `thread.message` or `thread.message-updated` carries `message`
and replaces the row with that ID or inserts it. `thread.messages` carries
`messages` and can explicitly replace the transcript with `replace:true`.
`queue.updated` carries `items` and `questions.updated` carries `pending`.
Turn lifecycle and metadata changes refresh their corresponding fields.

## Send and human input

Send text via `routed.orchestrator.send` with `threadId`, `content` and a
stable `clientRequestId`. The reply acknowledges admission. Turn progress and
output arrive through the thread's view.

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
versions. A host that cannot show live views does not know `view` and ends the stream.
An older host can also return `forbidden` for an unknown method, so a refusal
alone cannot establish that an advertised feature is missing.

### Transcript window and rows

The whole state of a thread holds at most 200 messages and 16 MiB. A growing message sends the whole
projected row. Replace by message ID. Base-relative text appends are an optimization of the local GUI
protocol and are not a phone update form.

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

Discover versions in `net.info.bots`. Follow the bots the device reaches with
`{"t":"view","kind":"bots"}`, and one bot's chat with `{"t":"view","kind":"bot","botId":"…"}`, on
`mousse.botsub`. Make bot calls on `mousse.botrpc`. The owner controls which device may reach which bot and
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

The model catalog revision is the opaque `models` string of the lists, when
supplied. Refresh the catalog when it changes. Thread settings have
a separate numeric `settingsRevision`. Pass it as `ifRevision` when the host advertises
`routed.threads.setModel` version 2 or later or
`routed.threads.setPermissionMode` version 3 or later. A stale
revision is refused with `thread_settings_changed`. Never silently strip
the guard to retry a stale edit.

## Vectors

[`vectors/app-session/session.json`](vectors/app-session/session.json) contains
hand-authored exchanges at the application stream boundary. `steps` are
ordered caller and host messages. `partsHex` contains binary parts in order.
`change` and `notice` are fixture actions that drive the host and are never sent
on the wire; `fixture.view` is the state it serves and what changed before the caller asked. The RPC results use a stub domain service. They illustrate framing and dispatch without specifying the full domain response schemas.
A `reset` case supplies a raw JSON header with a valid length prefix and
expects a transport reset.
