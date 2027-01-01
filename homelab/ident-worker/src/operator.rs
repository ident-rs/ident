pub const COMMAND_QUEUE: &str = "operator-commands";

pub const ANSWER_QUEUE: &str = "operator-answers";

/// The secret of `DEPLOY_KEY`. Without `IDENT_`, or a Worker of a release before it would refuse it.
pub(crate) const QUESTION_KEY: &str = "QUESTION_KEY";

pub const COMMAND_RETRIES: u32 = 5;

pub const COMMAND_RETRY_SECS: u32 = 20;
