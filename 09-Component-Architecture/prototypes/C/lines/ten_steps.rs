#[derive(Form)]
pub struct Incident {
    github: Use<Github>,
    slack: Use<Slack>,
    repo: String,
    title: String,
    owner: String,
}
impl Steps for Incident {
    const KEY: &'static str = "ops.incident";
    type Stops = IncidentStops;
    type Output = Issue;
    fn metadata() -> Metadata {
        Metadata::new("Open an incident", "Issue, follow-up and message")
    }
    fn run(&self, past: &mut Past<Self>) -> Result<Issue, Halt> {
        let gh = &self.github;
        let issue = past.step::<Created>(|| {
            gh.call(CreateIssue {
                repo: self.repo.clone(),
                title: self.title.clone(),
            })
        })??;
        past.step::<Labelled>(|| {
            gh.call(AddLabels {
                issue: issue.number,
                labels: vec!["incident".into()],
            })
        })??;
        past.step::<Assigned>(|| {
            gh.call(Assign {
                issue: issue.number,
                who: self.owner.clone(),
            })
        })??;
        let follow = past.step::<Followed>(|| {
            gh.call(CreateIssue {
                repo: self.repo.clone(),
                title: format!("Follow-up: {}", self.title),
            })
        })??;
        past.step::<FollowLabelled>(|| {
            gh.call(AddLabels {
                issue: follow.number,
                labels: vec!["follow-up".into()],
            })
        })??;
        past.step::<Linked>(|| {
            gh.call(Comment {
                issue: issue.number,
                text: format!("follow-up: #{}", follow.number),
            })
        })??;
        past.step::<BackLinked>(|| {
            gh.call(Comment {
                issue: follow.number,
                text: format!("incident: #{}", issue.number),
            })
        })??;
        let card = past.step::<Told>(|| {
            self.slack.call(PostCard {
                to: "#ops".into(),
                text: self.title.clone(),
                reply: String::new(),
            })
        })??;
        past.step::<Noted>(|| {
            gh.call(Comment {
                issue: issue.number,
                text: format!("told ops at {}", card.ts),
            })
        })??;
        past.step::<Reported>(|| {
            gh.call(AddLabels {
                issue: issue.number,
                labels: vec!["reported".into()],
            })
        })??;
        Ok(issue)
    }
}
