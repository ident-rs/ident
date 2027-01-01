use http::StatusCode;
use ident_base::{Slot, UnixTime};

use crate::authorize::client_row;
use crate::client::client_key;
use crate::interaction::Browser;
use crate::names::Ticket;
use crate::provider::Provider;
use crate::record::{Key, Record, Requested};
use crate::step::{Asking, Load, Next, Outcome, Step};

fn nobody() -> Next {
    Next::Done(Outcome::Asking(Asking::default()))
}

impl Provider {
    /// Who asks with this ticket, for the page that signs somebody in. The ticket stays as it is.
    pub fn asking(&self, ticket: &Ticket, browser: &Browser, now: UnixTime) -> Step {
        let ctx = self.ctx(browser, now, StatusCode::SEE_OTHER);
        let key = Key::Ticket(ticket.digest());
        Step::Load(Load::new(vec![key], move |rows, _| {
            let Some(Slot::Row(row)) = rows.get(&key) else {
                return nobody();
            };
            let Record::Ticket(ticket) = row.record() else {
                return nobody();
            };
            if !ticket.binding.ct_eq(&ctx.binding) {
                return nobody();
            }
            let Requested::Authorization(request) = &ticket.request else {
                return nobody();
            };
            let (request, client) = (request.clone(), client_key(&request.client));
            Next::Load(Load::new(vec![client], move |rows, _| {
                let asking = client_row(rows, &client)
                    .filter(|(_, client)| {
                        client.owner(&request.client) == request.owner
                            && client.registers(&request.redirect_uri)
                    })
                    .map(|(_, client)| Asking {
                        name: client.name().cloned(),
                        amr: client.amr,
                    });
                Next::Done(Outcome::Asking(asking.unwrap_or_default()))
            }))
        }))
    }
}
