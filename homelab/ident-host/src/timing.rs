#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Answer {
    AfterSteps,
    /// Before its steps, alike for everybody.
    BeforeSteps,
}
