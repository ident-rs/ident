use crate::ProblemType;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Told {
    Go,
    Refused(ProblemType),
}

pub(crate) const fn told(status: u16, locations: usize) -> Told {
    match (status, locations) {
        (303, 1) => Told::Go,
        (400, _) => Told::Refused(ProblemType::Rejected),
        _ => Told::Refused(ProblemType::Server),
    }
}

#[cfg(test)]
mod tests {
    use super::{Told, told};
    use crate::ProblemType;

    #[test]
    fn only_a_303_with_one_location_sends_the_page_on() {
        assert_eq!(told(303, 1), Told::Go);
        for (status, locations) in [(303, 0), (303, 2), (302, 1), (200, 0), (200, 1), (500, 0)] {
            assert_eq!(
                told(status, locations),
                Told::Refused(ProblemType::Server),
                "{status} {locations}"
            );
        }
        for locations in [0, 1] {
            assert_eq!(
                told(400, locations),
                Told::Refused(ProblemType::Rejected),
                "{locations}"
            );
        }
    }
}
