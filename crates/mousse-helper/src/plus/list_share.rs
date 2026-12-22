//! Two computers of one Mousse ID exchange its signed device list
//! (docs/account-trust-design.md §5.3), so one that cannot reach Plus still
//! hears from the other who joined and who left.
//!
//! On every connection between them the caller opens a `mousse-devices`
//! stream, sends what it holds (`{1: the signed list, 2: the key chain}`)
//! and finishes; the host takes it if it is newer, answers with what it
//! holds then, and finishes. Later either side opens another one when its
//! list changed. One that is on no account sends, and answers, which
//! membership of it ended (`{3: endpoint}`): if the other one's list still
//! names that one, it counts as gone, also before Plus says so. A computer sends its list to, and takes one from, only a
//! computer its own list names. Trust comes from the signature alone
//! ([`super::account::Account::take_from_peer`]).

use std::sync::Arc;

use mousse_net_core::mux::PriorityClass;
use mousse_net_core::ErrorCode;
use mousse_net_io::store::short_id;
use mousse_net_io::{Connection, MuxStream};
use tokio::sync::watch;

use crate::applog;
use crate::engine::stream::{self, MessageReader};
use crate::engine::Engine;
use crate::limits::{helper, ms};

/// The stream label.
pub const LIST_LABEL: &str = "mousse-devices";

/// The wire minor that brought the stream (`spec/wire.md` section 2): none
/// is opened to an older peer.
const LIST_MIN_MINOR: u64 = 7;

/// Tell the computer at the other end of `conn` which list is in force
/// here: at once on a connection this computer made, and on either kind
/// whenever it changes. `opened`: on an inbound one, when its caller has
/// opened a stream, before which the host may open none.
pub async fn share(
    engine: Arc<Engine>,
    conn: Arc<Connection>,
    opened: Option<watch::Receiver<bool>>,
) {
    let Some(account) = engine.account().cloned() else {
        return;
    };
    let mut lists = account.listed();
    if conn.hello_minor().await.is_none() || !conn.supports_minor(LIST_MIN_MINOR) {
        return;
    }
    if let Some(mut opened) = opened {
        // The caller's first message gets the list held then.
        lists.mark_unchanged();
        if opened.wait_for(|o| *o).await.is_err() {
            return;
        }
    } else {
        lists.mark_changed();
    }
    loop {
        tokio::select! {
            changed = lists.changed() => if changed.is_err() {
                return;
            },
            _ = conn.closed() => return,
        }
        let listed = lists.borrow_and_update().clone();
        let message = match listed {
            Some(listed) if listed.names(conn.peer()) => listed.message(),
            None => match account.signed_out(&engine) {
                Some(message) => message,
                None => continue,
            },
            _ => continue,
        };
        exchange(&engine, &conn, &message).await;
    }
}

/// Send `message` on a stream of its own and take the answer.
async fn exchange(engine: &Engine, conn: &Connection, message: &[u8]) {
    let Ok(stream) = conn
        .open_stream(PriorityClass::Interactive, LIST_LABEL)
        .await
    else {
        return;
    };
    let (reader, writer) = stream.split();
    if stream::write(&writer, message).await.is_err() {
        return;
    }
    writer.finish();
    let wait = ms(helper().removal_answer_wait_ms());
    if let Ok(Some(answer)) = MessageReader::new(reader).next_within(wait).await {
        take(engine, conn, &answer);
    }
}

/// Take the list of a computer that opened a stream, and answer with the
/// one held here now.
pub async fn serve(engine: Arc<Engine>, conn: Arc<Connection>, stream: MuxStream) {
    let (reader, writer) = stream.split();
    let held = || engine.account().and_then(|a| a.listed().borrow().clone());
    if let Some(message) = engine.account().and_then(|a| a.signed_out(&engine)) {
        if stream::write(&writer, &message).await.is_ok() {
            writer.finish();
        }
        return;
    }
    if !held().is_some_and(|l| l.names(conn.peer())) {
        writer.reset(ErrorCode::NotAuthorized);
        return;
    }
    let wait = ms(helper().removal_answer_wait_ms());
    let Ok(Some(message)) = MessageReader::new(reader).next_within(wait).await else {
        writer.reset(ErrorCode::ProtocolError);
        return;
    };
    take(&engine, &conn, &message);
    // The one just taken may have left that computer out.
    match held().filter(|l| l.names(conn.peer())) {
        Some(listed) => {
            if stream::write(&writer, &listed.message()).await.is_ok() {
                writer.finish();
            }
        }
        None => writer.reset(ErrorCode::NotAuthorized),
    }
}

fn take(engine: &Engine, conn: &Connection, message: &[u8]) {
    let Some(account) = engine.account() else {
        return;
    };
    if let Err(why) = account.take_from_peer(engine, conn.peer(), message) {
        applog::line(format!(
            "account trust: a device list from {} was not taken: {why}",
            short_id(conn.peer())
        ));
    }
}
