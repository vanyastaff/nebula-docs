//! Jira: move an issue to a status by its name.
use b::{nodes::Api, prelude::*};

#[derive(Data)]
pub struct Status { name: String }
#[derive(Data)]
pub struct Transition { id: String, to: Status }
#[derive(Data)]
pub struct Transitions { transitions: Vec<Transition> }
#[derive(Data)]
pub struct Chosen { id: String }

#[derive(Write)]
#[http(POST "/rest/api/3/issue/{issue}/transitions", never, found = "/rest/api/3/issue/{issue}?fields=status", shows = "/fields/status/name={status}")]
pub struct Transit { issue: String, transition: Chosen, #[look] status: String }

/// Move an issue
/// To another status, if the workflow of the project allows it now
#[derive(Form)]
pub struct MoveIssue { jira: Use<Api>, issue: String, status: String }
#[component("jira.move_issue")]
impl MoveIssue {
    async fn run(self, cx: Cx<Self>, transit: May<Transit>) -> Result<String> {
        let all: Transitions = cx.look(&self.jira, Get::to("/rest/api/3/issue/{}/transitions").at(&self.issue)).await?;
        let way = all.transitions.into_iter().find(|t| t.to.name == self.status).ok_or_else(|| Fault::bad(format!("{} cannot go to {} now", self.issue, self.status)))?;
        cx.send(transit, &self.jira, &Transit { issue: self.issue, transition: Chosen { id: way.id.clone() }, status: self.status }).await?;
        Ok(way.id)
    }
}
#[cfg(test)]
mod tests { // E14: no engine, no store, no saved connection
    use super::*;
    use b::{block_on, http::HttpClient, json::Json, world};
    use std::sync::Arc;
    #[test]
    fn a_component_is_tested_alone() {
        world::at("alone.jira", |s| s.replies.entry("GET /rest/api/3/issue/A-1/transitions".into()).or_default().push(Json::parse(r#"{"transitions":[{"id":"31","to":{"name":"Done"}}]}"#).unwrap()));
        let form = |status: &str| MoveIssue { jira: Use::fake(Arc::new(HttpClient::new("https://alone.jira", Auth::Nobody))), issue: "A-1".into(), status: status.into() };
        assert_eq!(block_on(form("Done").run(Cx::test(()))).unwrap(), "31");
        assert_eq!(block_on(form("Lost").run(Cx::test(()))).unwrap_err().to_string(), "A-1 cannot go to Lost now");
        assert_eq!(world::log("alone.jira").iter().filter(|l| l.starts_with("POST")).count(), 1);
    }
}
