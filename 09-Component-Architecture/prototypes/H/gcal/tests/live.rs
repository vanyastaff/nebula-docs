use b::{block_on, engine::*, json::Json, nodes::CATALOG, prelude::*, record::Call as Doc, store::*, world}; use std::sync::Arc;
fn j(t: &str) -> Json { Json::parse(t).unwrap() }
const H: &str = "www.googleapis.com"; const AT: &str = "/calendar/v3/calendars";
fn say(l: &str, r: &str) { world::at(H, |s| s.replies.entry(l.replace("~", AT)).or_default().push(j(r))) }
fn node(k: &str, d: &str) -> Doc { Doc::parse(&format!(r#"{{"use":"gcal.{k}","v":1,"data":{{"on":null,{d}}},"sources":[{{"kind":"use","path":"/on","id":"cal","of":"google.calendar"}}]}}"#)).unwrap() }
fn run(e: &Engine, who: &str, d: &Doc) -> Result<Ended, Fault> { e.bind(d, &Default::default()).map_err(|r| Fault::bad(format!("{} {}", r[0].at, r[0].why)))?; block_on(e.step(who, d, &Json::Null)) }
fn posts() -> Vec<String> { world::log(H).into_iter().filter(|l| !l.starts_with("GET")).collect() }
const EV: &str = r#"{"kind":"calendar#event","id":"e1","updated":"1","status":"confirmed","summary":"x","start":{"dateTime":"a","timeZone":"UTC"},"end":{"dateTime":"b"}}"#;
#[test]
fn a_day_with_google_calendar() {
    let cat = [CATALOG, gcal::ENTRIES].concat(); let store = Arc::<Store>::default(); let e = Engine::new(&cat, store.clone());
    // consent, as Google answers
    e.save("me", r#"{"use":"google.calendar_account","v":1,"data":{"client_id":"app","client_secret":"S"}}"#); e.save("cal", r#"{"use":"google.calendar","v":1,"data":{"account":null},"sources":[{"kind":"use","path":"/account","id":"me","of":"google.calendar_account"}]}"#);
    assert!(e.consent_page("me").unwrap().contains("access_type=offline&prompt=consent&client_id=app&scope=https%3A%2F%2F")); world::at("oauth2.googleapis.com", |s| s.replies.insert("POST /token".into(), vec![j(r#"{"access_token":"A1","refresh_token":"R1","expires_in":3599,"scope":"calendar","token_type":"Bearer"}"#)])); block_on(e.consent_back("me", "code")).unwrap();
    // 1: an answer with fields that nobody named
    say("GET ~/c/events", &format!(r#"{{"kind":"calendar#events","etag":"x","items":[{EV}],"nextPageToken":"p2"}}"#)); say("GET ~/c/events?pageToken=p2", r#"{"items":[],"nextSyncToken":"s1"}"#);
    let Ended::Done(l) = run(&e, "r/l", &node("list_events", r#""calendar":"c""#)).unwrap() else { panic!() }; assert_eq!(l.list().len(), 1); assert!(world::log(H)[0].ends_with("bearer A1"));
    // 2: the poll starts, an old token (410), an edit
    let t = |c: &str| node("changed_event", &format!(r#""calendar":"{c}""#)); say("GET ~/d/events", &format!(r#"{{"items":[{EV}],"nextSyncToken":"s1"}}"#)); assert_eq!(block_on(e.poll("t", &t("d"))).unwrap().len(), 0); world::at(H, |s| s.refuse.insert(format!("GET {AT}/d/events?syncToken=s1"), "410 gone".into()));
    assert_eq!(block_on(e.poll("t", &t("d"))).unwrap().len(), 0); assert_eq!(block_on(e.poll("t", &t("d"))).unwrap().len(), 1); say("GET ~/home/events", r#"{"items":[],"nextSyncToken":"HOME"}"#); let n = world::log(H).len(); block_on(e.poll("t", &t("home"))).unwrap(); assert_eq!(world::log(H)[n].split(' ').nth(1).unwrap(), format!("{AT}/home/events")); // the old mark is never sent to the new calendar
    // 3: the letter
    say("POST ~/d/events/watch", r#"{"kind":"api#channel","resourceId":"r9","expiration":"90000000"}"#); block_on(e.hook("h", Moment::On(&node("on_change", r#""calendar":"d""#)))).unwrap(); let line = posts().pop().unwrap(); let token = line.split("\"token\":\"").nth(1).unwrap().split('"').next().unwrap().to_string();
    let come = |t: &str, state: &str| block_on(e.hook("h", Moment::Delivery(vec![("x-goog-channel-token".into(), t.into()), ("x-goog-resource-state".into(), state.into()), ("x-goog-message-number".into(), "7".into())], String::new())));
    assert_eq!(come("FORGED", "exists").unwrap_err().to_string(), "the letter does not prove where it comes from"); assert_eq!(come(&token, "sync").unwrap(), Heard::Nothing); assert!(matches!(come(&token, "exists").unwrap(), Heard::Events(v) if v[0].0 == "7"));
    // 4: seven days later the channel is made anew before it dies, and the old one is stopped
    block_on(e.hook("h", Moment::Clock)).unwrap(); assert!(posts().pop().unwrap().contains("/watch")); world::CLOCK.store(90_000 - 1000, std::sync::atomic::Ordering::SeqCst); say("POST ~/d/events/watch", r#"{"resourceId":"r10","expiration":"180000000"}"#); world::at(H, |s| { s.replies.get_mut(&format!("POST {AT}/d/events/watch")).unwrap().remove(0); });
    block_on(e.hook("h", Moment::Clock)).unwrap(); let p = posts(); assert!(p[p.len() - 2].contains("/watch") && p[p.len() - 1].contains("/channels/stop") && p[p.len() - 1].contains("r9"), "{p:?}"); assert!(come(&token, "exists").is_err()); block_on(e.hook("h", Moment::Off)).unwrap(); assert!(posts().pop().unwrap().contains("r10"));
    // 5: a lost answer to `create`: Google says 409, and the event is fetched
    say("POST ~/d/events", EV); say(&format!("GET ~/d/events/{}", e.space.outside("r/c:CreateEvent")), EV); world::at(H, |s| { s.lose_answer = true; s.conflicts = true }); let c = node("create_event", r#""calendar":"d","summary":"s","start":{"date_time":"a"},"end":{"date":"b"}"#).write().to_string().replace("date_time", "dateTime"); let Ended::Done(v) = run(&e, "r/c", &Doc::parse(&c).unwrap()).unwrap() else { panic!() }; assert_eq!(v.get("id").str(), Some("e1"));
    let p = posts(); assert_eq!(p.iter().filter(|l| l.starts_with(&format!("POST {AT}/d/events {{"))).count(), 1); assert!(p.last().unwrap().starts_with("409")); assert!(p[p.len() - 2].contains(&format!(r#""id":"{}""#, e.space.outside("r/c:CreateEvent"))));
    // 6: a question over several calendars; delete after a yes, in one node
    say("POST /calendar/v3/freeBusy", r#"{"kind":"calendar#freeBusy","calendars":{"c":{"busy":[{"start":"1","end":"2"}]}}}"#); let b = Doc::parse(r#"{"use":"gcal.free_busy","v":1,"data":{"calendars":null,"from":"1","to":"2"},"sources":[{"kind":"rows","path":"/calendars","rows":[{"name":"me","data":{"on":null,"calendar":"c"},"sources":[{"kind":"use","path":"/on","id":"cal","of":"google.calendar"}]}]}]}"#).unwrap(); assert_eq!(run(&e, "r/b", &b).unwrap(), Ended::Done(j(r#"[{"calendar":"c","start":"1","end":"2"}]"#)));
    let d = node("delete_series", r#""calendar":"d","series":"e1""#); let Ended::Waits { on: "person", shown, token } = run(&e, "r/d", &d).unwrap() else { panic!() }; assert_eq!(shown, "Delete the series e1 of d?"); e.answer(&token, j(r#"{"yes":true}"#)).unwrap(); assert_eq!(run(&e, "r/d", &d).unwrap(), Ended::Done(Json::Bool(true))); assert!(posts().pop().unwrap().starts_with(&format!("DELETE {AT}/d/events/e1")));
    // 7: what a person reads before any of it runs
    for c in gcal::ENTRIES.iter().map(ComponentDefinition::card).filter(|c| !c.get("sends").list().is_empty()) { println!("CATALOG {} sends {}", c.get("use"), c.get("sends")) }
    assert!(gcal::ENTRIES.iter().filter(|e| ["gcal.list_events", "gcal.find_slot", "gcal.changed_event"].contains(&e.key)).all(|e| e.all_sends().is_empty()));
}
