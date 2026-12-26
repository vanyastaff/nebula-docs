//! The life of connections and credentials: open, open again when something below has changed, close when a login was stolen.
use crate::*;

impl Engine {
    /// The record as this build reads it: an old version is moved on the way.
    pub(crate) fn thing(&self, id: &str) -> Result<Json> {
        let mut r = self.0.disk.now().things.get(id).cloned().ok_or_else(|| Fault::wrong(format!("`{id}` does not exist")))?;
        let m = self.0.reg.thing(&r)?.def.metadata; if r.get("v") != &Json::Num(i64::from(m.version)) { (m.upgrades)().apply(&mut r, m.version)?; } let k = self.0.reg.key(&r); r.put("/use", Json::text(k)); Ok(r)
    }
    /// All ids below a thing, however deep.
    pub(crate) fn below(&self, id: &str) -> BTreeSet<String> { let mut all = BTreeSet::new(); let mut next = vec![id.to_owned()];
        while let Some(x) = next.pop() { let mut l = vec![]; if let Some(r) = self.0.disk.now().things.get(&x) { ids(r, true, &mut l) } for y in l { if all.insert(y.clone()) { next.push(y) } } } all }
    fn make<'a>(&'a self, id: &'a str) -> BoxFut<'a, Result<(Box<dyn Live>, Option<u64>, BTreeSet<String>)>> { Box::pin(async move {
        let r = self.thing(id)?;
        if r.get("state").as_str() == Some("revoked") { return Err(Fault::new(Why::Later, format!("`{id}` was revoked; nothing was sent"))) }
        let t = *self.0.reg.thing(&r)?;
        self.bind(&r).await?;
        let cx = CallCx::opening(format!("make:{id}#{}", self.0.issue.fetch_add(1, SeqCst)), Arc::new(self.clone()));
        let back = t.def.inputs.iter().any(|a| matches!(a.spec, Spec::Back)).then(|| format!("https://nebula.test/back?state={}", self.state(id)));
        let made = (t.make)(Arc::clone(&cx), r, back).await?;
        let mut looked = BTreeSet::new(); for (x, spoke) in cx.opened() { if spoke { looked.extend(self.below(&x)) } looked.insert(x); }
        match made { Made::SignIn(url) => { if let Some(r) = self.0.disk.now().things.get_mut(id) { r.put("/sign_in", Json::text(url)) } Err(Fault::new(Why::Later, format!("`{id}`: a person has to sign in"))) }
            // the next refresh token is stored before anybody uses the new secret; the code is good for one time
            Made::Up { live, until, left } => { if let Some(r) = self.0.disk.now().things.get_mut(id) && left != Json::Null { r.put("/left", left); r.cut("/code"); r.cut("/sign_in"); } Ok((live, until, looked)) } }
    }) }
    pub(crate) async fn open_one(&self, id: &str) -> Result<()> {
        let old = lock(&self.0.live).get(id).map(|u| u.until);
        match old { None => { let (live, until, looked) = self.make(id).await?; lock(&self.0.live).insert(id.into(), Up { live: live.into(), looked, until }); }
            Some(Some(until)) if until <= self.0.disk.now().clock => { self.again(BTreeSet::from([id.to_owned()])).await?; }                    // the lease is over
            Some(_) => {} }
        Ok(())
    }
    /// Opens what a call names itself, and what that stands on, before any code of the verb runs. Calls inside it open theirs when they run.
    pub(crate) fn bind<'a>(&'a self, r: &'a Json) -> BoxFut<'a, Result<()>> { Box::pin(async move {
        let mut all = vec![]; ids(r, false, &mut all);
        for id in all { for low in self.below(&id) { if lock(&self.0.live).contains_key(&low) { self.open_one(&low).await? } } self.open_one(&id).await? }
        Ok(())
    }) }
    /// Makes these new, and everything that looked at one of them while it was opened: the lowest first. Everybody keeps his cell; a request on its way keeps the old client.
    async fn again(&self, mut dirty: BTreeSet<String>) -> Result<Vec<String>> {
        loop { let more: Vec<String> = lock(&self.0.live).iter().filter(|(k, u)| !dirty.contains(*k) && !u.looked.is_disjoint(&dirty)).map(|(k, _)| k.clone()).collect(); if more.is_empty() { break } dirty.extend(more) }
        let mut done = vec![];
        while let Some(id) = dirty.iter().find(|id| self.below(id).is_disjoint(&dirty)).or(dirty.first()).cloned() {
            dirty.remove(&id);
            if !lock(&self.0.live).contains_key(&id) { continue }
            let (live, until, looked) = self.make(&id).await?;
            if let Some(u) = lock(&self.0.live).get_mut(&id) { u.live.renew(&*live)?; u.looked = looked; u.until = until; }
            done.push(id);
        }
        Ok(done)
    }
    fn state(&self, id: &str) -> String { format!("state-of-{}{id}", self.0.disk.tenant) }                                  // the real one is random and good for one time
    /// C1. Where to send the person, if one is needed.
    pub fn sign_in(&self, id: &str) -> Option<String> { let _ = wait(self.open_one(id)); self.0.disk.now().things.get(id).and_then(|r| r.get("sign_in").as_str().map(str::to_owned)) }
    /// The browser has come back.
    pub fn came_back(&self, id: &str, state: &str, code: &str) -> Result<()> {
        if state != self.state(id) { return Err(Fault::new(Why::Refused, "this answer belongs to nobody")) }
        if let Some(r) = self.0.disk.now().things.get_mut(id) { r.put("/code", Json::Clear(Quiet::new(code))); r.cut("/left"); }
        if lock(&self.0.live).contains_key(id) { wait(self.again(BTreeSet::from([id.to_owned()]))).map(drop) } else { wait(self.open_one(id)) }
    }
    /// S4. A new secret, also after a revoke. Says what was made new.
    pub fn rotate(&self, id: &str, record: Json) -> Result<Vec<String>> {
        self.0.disk.now().things.insert(id.into(), record);
        let was_shut: Vec<String> = { let mut c = lock(&self.0.closed); let l = c.iter().filter(|(_, by)| *by == id).map(|(k, _)| k.clone()).collect(); c.retain(|_, by| by != id); l };
        wait(self.again(was_shut.into_iter().chain([id.to_owned()]).collect()))
    }
    /// The secret was stolen. Nothing new is sent with it or with anything that stands on it, a role made from it included, and every wire drops its connections now.
    /// A call waits until somebody binds a new secret; what was on its way is `Unknown`.
    pub fn revoke(&self, id: &str) -> Vec<String> {
        if let Some(r) = self.0.disk.now().things.get_mut(id) { r.put("/state", Json::text("revoked")) }
        let up: Vec<String> = lock(&self.0.live).keys().cloned().collect();
        let mut hit: Vec<String> = up.into_iter().filter(|k| k == id || self.below(k).contains(id)).collect(); hit.sort();
        { let mut c = lock(&self.0.closed); for k in &hit { c.insert(k.clone(), id.into()); } }
        for k in &hit { if let Some(u) = lock(&self.0.live).get(k) { u.live.shut() } }
        hit
    }
    /// What subscriptions, limits and the ledger know a connection by: its row and the revision a **person** gave it. No name of a need is in it, so an upgrade changes nothing.
    pub fn identity(&self, id: &str) -> Result<String> { let r = self.thing(id)?; Ok(format!("{id}:{}", u32::read(r.get("rev")).unwrap_or(0))) }
}
