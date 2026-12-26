//! `core.datetime` of nebula, and its next release. Question 1 of the final (`cargo test -p app --test q1 -- --nocapture`) runs both over 200 stored nodes.
//! In a real crate only `v2` is left; what `v1` was stands in `forms.lock`.
pub mod v1 {
    use form::form;
    //#begin v1
    #[form]
    #[derive(Debug, Clone, Copy, PartialEq)]
    pub enum Unit { Milliseconds, Seconds, Minutes, Hours, Days, Weeks }
    #[form]
    #[derive(Debug, Clone, Copy, PartialEq)]
    pub enum Op { Format, Parse, Add, Subtract, #[ask("Difference")] Diff }
    #[form(by(op: Op))]
    #[derive(Debug, PartialEq)]
    pub enum DateTimeOp {
        #[when(op is Op::Format)]
        Format {
            input: String,
            format: String,
            #[ask("UTC offset, seconds")]
            tz_offset_seconds: Option<i32>,
        },
        #[when(op is Op::Parse)]
        Parse {
            input: String,
            format: Option<String>,
        },
        #[when(op is Op::Add)]
        Add {
            input: String,
            #[ask(range = 0..)]
            amount: i64,
            #[ask(default = Unit::Seconds)]
            unit: Unit,
        },
        #[when(op is Op::Subtract)]
        Subtract {
            input: String,
            #[ask(range = 0..)]
            amount: i64,
            #[ask(default = Unit::Seconds)]
            unit: Unit,
        },
        Diff { from: String, to: String, #[ask(default = Unit::Seconds)] unit: Unit },
    }
    #[form(name = "DateTimeInput")]
    #[derive(Debug, PartialEq)]
    pub struct DateTimeInput {
        #[ask("Operation")]
        pub op: Op,
        #[cases]
        pub args: DateTimeOp,
    }
    //#end
    /// What the node does, as far as the form decides it.
    pub fn run(d: DateTimeInput) -> String {
        match d.args {
            DateTimeOp::Format { input, format, tz_offset_seconds: tz } => format!("format {input} {format} {tz:?}"), DateTimeOp::Parse { input, .. } => format!("parse {input} None"),
            DateTimeOp::Add { input, amount, unit } => format!("add {input} {amount} {unit:?} None"), DateTimeOp::Subtract { input, amount, unit } => format!("subtract {input} {amount} {unit:?}"), DateTimeOp::Diff { from, to, unit } => format!("diff {from} {to} {unit:?}"),
        }
    }
}
pub mod v2 {
    use form::form;
    //#begin v2
    #[form]
    #[derive(Debug, Clone, Copy, PartialEq)]
    pub enum Unit { Milliseconds, Seconds, Minutes, Hours, Days, Weeks }
    #[form]
    #[derive(Debug, Clone, Copy, PartialEq)]
    pub enum Op { Format, Parse, Add, Subtract, #[ask("Difference")] Diff }
    #[form(by(op: Op))]
    #[derive(Debug, PartialEq)]
    pub enum DateTimeOp {
        #[when(op is Op::Format)]
        Format {
            input: String,
            format: String,
        },
        #[when(op is Op::Parse)]
        Parse {
            input: String,
            format: Option<String>,
            #[was(beyond = ask)]
            #[ask("UTC offset, seconds")]
            tz_offset_seconds: Option<i32>,
        },
        #[when(op is Op::Add)]
        Add {
            input: String,
            #[was("amount")]
            #[ask(range = 0..)]
            count: i64,
            #[ask(default = Unit::Days)]
            unit: Unit,
            format: Option<String>,
        },
        #[when(op is Op::Subtract)]
        Subtract {
            input: String,
            #[was("amount")]
            #[ask(range = 0..)]
            count: i64,
            #[ask(default = Unit::Days)]
            unit: Unit,
        },
        Diff { from: String, to: String, #[ask(default = Unit::Days)] unit: Unit },
    }
    #[form("core.datetime")]
    #[derive(Debug, PartialEq)]
    pub struct DateTimeInput {
        #[ask("Operation")]
        pub op: Op,
        #[cases]
        pub args: DateTimeOp,
    }
    //#end
    pub fn run(d: DateTimeInput) -> String {
        match d.args {
            DateTimeOp::Format { input, format } => format!("format {input} {format} None"), DateTimeOp::Parse { input, tz_offset_seconds: tz, .. } => format!("parse {input} {tz:?}"),
            DateTimeOp::Add { input, count, unit, format } => format!("add {input} {count} {unit:?} {format:?}"), DateTimeOp::Subtract { input, count, unit } => format!("subtract {input} {count} {unit:?}"), DateTimeOp::Diff { from, to, unit } => format!("diff {from} {to} {unit:?}"),
        }
    }
}
