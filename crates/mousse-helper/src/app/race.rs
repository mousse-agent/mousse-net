//! One dial's race between a host's own routes and its relay.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use mousse_net_io::NetError;

/// How long the search of the local network has before the relay is dialled
/// beside it. A host at home has answered by then, so the relay stays
/// unused; elsewhere nothing answers, and the search takes seconds. The
/// phone has the same rule (`RELAY_HEAD_START` in mousse-client's
/// `session.rs`).
pub(super) const RELAY_HEAD_START: Duration = Duration::from_millis(500);

/// A way the race went past.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Miss {
    /// The search ended without reaching the host. `silent`: nothing
    /// answered, so a route that comes back may still lead there.
    Search { silent: bool },
    /// The relay was up while the search still ran.
    Overtaken,
    /// The relay did not reach the host.
    Relay,
}

/// One way's dial. Boxed: a dial is a large future, and several fill a
/// worker's stack.
pub(super) type Dial<'a, T> = Pin<Box<dyn Future<Output = Result<T, NetError>> + Send + 'a>>;

/// Why a race reached nobody.
#[derive(Debug)]
pub(super) enum Lost {
    /// The host itself refused: no other way changes that.
    Refused(NetError),
    /// Neither way led to it.
    Unreached(NetError),
}

/// Reach a host by `search` (its own routes) or `relay`, whichever is up
/// first. The relay is dialled `head` after the search began, or with
/// `None` once the search has failed. The host's own refusal ends the race,
/// whichever way it came. Any other failure leaves the other way its time;
/// `again` runs beside the relay once the search is over. `missed` is told
/// of each way as the race goes past it. When both fail, the relay's error
/// is returned.
pub(super) async fn race<'a, T>(
    head: Option<Duration>,
    search: Option<Dial<'a, T>>,
    mut relay: Option<Dial<'a, T>>,
    again: impl FnOnce() -> Dial<'a, T>,
    missed: impl Fn(Miss),
) -> Result<T, Lost> {
    let mut relayed = None;
    let mut last = None;
    if let Some(mut search) = search {
        let early = match head.filter(|_| relay.is_some()) {
            Some(head) => tokio::time::timeout(head, &mut search).await.ok(),
            None => Some((&mut search).await),
        };
        let found = match (early, relay.as_mut()) {
            (Some(found), _) => found,
            (None, None) => search.await,
            (None, Some(up)) => tokio::select! {
                biased;
                found = &mut search => found,
                up = up => match up {
                    Ok(up) => {
                        missed(Miss::Overtaken);
                        return Ok(up);
                    }
                    Err(e) if super::relay::host_refused(&e) => return Err(Lost::Refused(e)),
                    Err(e) => {
                        missed(Miss::Relay);
                        relay = None;
                        relayed = Some(e);
                        search.await
                    }
                },
            },
        };
        match found {
            Ok(found) => return Ok(found),
            Err(e) => {
                let route_only = mousse_net_io::caller::route_refused(&e);
                // The host's own answer; a refusal of these routes only
                // (`ROUTE_NOT_ALLOWED`) leaves the relay.
                if matches!(e, NetError::Closed(_) | NetError::Version { .. }) && !route_only {
                    return Err(Lost::Refused(e));
                }
                missed(Miss::Search {
                    silent: !route_only,
                });
                last = Some(e);
            }
        }
    }
    if let Some(relay) = relay {
        let up = tokio::select! {
            up = relay => up,
            // It ends with a path or the host's own refusal.
            back = again() => return back.map_err(Lost::Refused),
        };
        match up {
            Ok(up) => return Ok(up),
            Err(e) if super::relay::host_refused(&e) => return Err(Lost::Refused(e)),
            Err(e) => {
                missed(Miss::Relay);
                relayed = Some(e);
            }
        }
    }
    Err(Lost::Unreached(relayed.or(last).unwrap_or_else(|| {
        NetError::Refused("no route to try".into())
    })))
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use mousse_net_core::ErrorCode;
    use mousse_net_io::conn::CloseReason;
    use tokio::time::{sleep, Instant};

    use super::*;

    const LONG: Duration = Duration::from_secs(3);

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    fn silent<T>() -> Result<T, NetError> {
        Err(NetError::Timeout("test"))
    }

    fn refused<T>() -> Result<T, NetError> {
        Err(NetError::Closed(CloseReason::Peer(
            ErrorCode::NotAuthorized,
        )))
    }

    type Said = Result<&'static str, NetError>;

    /// Races a search and a relay that end after a while, with a LAN that is
    /// back `back` after the search was over. Returns what came of it, when,
    /// what was missed, and when the relay was dialled.
    async fn run(
        head: Option<Duration>,
        (after, found): (Duration, Said),
        (opens, up): (Duration, Said),
        back: Option<Duration>,
    ) -> (
        Result<&'static str, Lost>,
        Duration,
        Vec<Miss>,
        Option<Duration>,
    ) {
        let began = Instant::now();
        let (missed, dialled) = (Mutex::new(Vec::new()), Mutex::new(None));
        let search: Dial<_> = Box::pin(async {
            sleep(after).await;
            found
        });
        let relay: Dial<_> = Box::pin(async {
            *dialled.lock().unwrap() = Some(began.elapsed());
            sleep(opens).await;
            up
        });
        let again = || -> Dial<_> {
            Box::pin(async move {
                match back {
                    Some(back) => sleep(back).await,
                    None => std::future::pending().await,
                }
                Ok("again")
            })
        };
        let said = race(head, Some(search), Some(relay), again, |m| {
            missed.lock().unwrap().push(m);
        })
        .await;
        let took = began.elapsed();
        let dialled = *dialled.lock().unwrap();
        (said, took, missed.into_inner().unwrap(), dialled)
    }

    #[tokio::test(start_paused = true)]
    async fn the_relay_is_dialled_only_when_the_search_is_late() {
        let head = Some(RELAY_HEAD_START);
        let (said, took, missed, dialled) =
            run(head, (ms(400), Ok("lan")), (ms(100), Ok("relay")), None).await;
        assert_eq!((said.unwrap(), took), ("lan", ms(400)));
        assert_eq!((missed, dialled), (vec![], None));

        let (said, took, missed, dialled) =
            run(head, (LONG, silent()), (ms(100), Ok("relay")), None).await;
        assert_eq!((said.unwrap(), took), ("relay", ms(600)));
        assert_eq!(
            (missed, dialled),
            (vec![Miss::Overtaken], Some(RELAY_HEAD_START))
        );

        // Late, but still before the relay is up.
        let (said, took, missed, _) =
            run(head, (ms(700), Ok("lan")), (LONG, Ok("relay")), None).await;
        assert_eq!((said.unwrap(), took, missed), ("lan", ms(700), vec![]));
    }

    #[tokio::test(start_paused = true)]
    async fn without_a_head_start_the_relay_waits_for_the_search_to_fail() {
        let (said, took, missed, dialled) =
            run(None, (LONG, silent()), (ms(100), Ok("relay")), None).await;
        assert_eq!((said.unwrap(), took), ("relay", LONG + ms(100)));
        assert_eq!(
            (missed, dialled),
            (vec![Miss::Search { silent: true }], Some(LONG))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_recovery_dials_both_at_once() {
        let head = Some(Duration::ZERO);
        let (said, took, _, dialled) =
            run(head, (ms(200), Ok("lan")), (ms(100), Ok("relay")), None).await;
        assert_eq!((said.unwrap(), took), ("relay", ms(100)));
        assert_eq!(dialled, Some(Duration::ZERO));
        let (said, took, ..) = run(head, (ms(50), Ok("lan")), (ms(100), Ok("relay")), None).await;
        assert_eq!((said.unwrap(), took), ("lan", ms(50)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_way_that_fails_leaves_the_other_its_time() {
        let head = Some(RELAY_HEAD_START);
        let (said, took, missed, _) = run(head, (LONG, Ok("lan")), (ms(100), silent()), None).await;
        assert_eq!(
            (said.unwrap(), took, missed),
            ("lan", LONG, vec![Miss::Relay])
        );
        // The relay dial goes on where it was, and a LAN that is back beats it.
        let miss = Miss::Search { silent: true };
        let (said, took, missed, _) =
            run(head, (ms(700), silent()), (LONG, Ok("relay")), None).await;
        assert_eq!(
            (said.unwrap(), took, missed),
            ("relay", RELAY_HEAD_START + LONG, vec![miss])
        );
        let (said, took, ..) = run(
            head,
            (ms(700), silent()),
            (LONG, Ok("relay")),
            Some(ms(300)),
        )
        .await;
        assert_eq!((said.unwrap(), took), ("again", ms(1_000)));
    }

    #[tokio::test(start_paused = true)]
    async fn the_hosts_refusal_ends_the_race_whichever_way_it_came() {
        let head = Some(RELAY_HEAD_START);
        let (said, took, ..) = run(head, (ms(600), refused()), (LONG, Ok("relay")), None).await;
        assert!(matches!(said, Err(Lost::Refused(_))), "{said:?}");
        assert_eq!(took, ms(600));
        let (said, took, ..) = run(head, (LONG, Ok("lan")), (ms(100), refused()), None).await;
        assert!(matches!(said, Err(Lost::Refused(_))), "{said:?}");
        assert_eq!(took, ms(600));
        // These routes only: the relay still counts.
        let route = Err(NetError::Closed(CloseReason::Peer(
            ErrorCode::RouteNotAllowed,
        )));
        let (said, _, missed, _) = run(head, (ms(10), route), (ms(100), Ok("relay")), None).await;
        assert_eq!(said.unwrap(), "relay");
        assert_eq!(missed, vec![Miss::Search { silent: false }]);
    }
}
