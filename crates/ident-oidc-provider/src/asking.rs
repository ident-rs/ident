use http::StatusCode;
use ident_base::{Slot, UnixTime};

use crate::authorize::{Authn, Ctx, Entry, client_row, entry, page, same_session};
use crate::client::client_key;
use crate::interaction::Browser;
use crate::names::Ticket;
use crate::profile::Group;
use crate::provider::Provider;
use crate::record::{Key, Record, Request, Requested, Stage};
use crate::step::{Asking, Closed, Load, NeedConsent, Next, Outcome, Step};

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

    /// What a consent ticket asks of the signed-in account. The ticket stays as it is.
    pub fn consent_question(&self, ticket: &Ticket, browser: &Browser, now: UnixTime) -> Step {
        let ctx = self.ctx(browser, now, StatusCode::SEE_OTHER);
        let key = Key::Ticket(ticket.digest());
        let ticket = ticket.clone();
        Step::Load(Load::new(vec![key], move |rows, _| {
            let Some(Slot::Row(row)) = rows.get(&key) else {
                return page();
            };
            let Record::Ticket(record) = row.record() else {
                return page();
            };
            if record.stage != Stage::Consent || !record.binding.ct_eq(&ctx.binding) {
                return page();
            }
            let Some((who, current)) = record.authn.as_ref().zip(ctx.login.as_ref()) else {
                return page();
            };
            if !same_session(who, current) {
                return page();
            }
            let Requested::Authorization(request) = &record.request else {
                return page();
            };
            Next::Load(consent_load(
                ctx.clone(),
                ticket.clone(),
                request.as_ref().clone(),
                current.clone(),
                None,
            ))
        }))
    }
}

fn consent_load(
    ctx: Ctx,
    ticket: Ticket,
    request: Request,
    who: Authn,
    groups: Option<Vec<Group>>,
) -> Load {
    let ckey = client_key(&request.client);
    Load::new(vec![ckey], move |rows, _| {
        let Some((_, client)) = client_row(rows, &ckey) else {
            return page();
        };
        if client.owner(&request.client) != request.owner
            || !client.registers(&request.redirect_uri)
        {
            return page();
        }
        let (again_ctx, again_ticket, again_request, again_who) =
            (ctx.clone(), ticket.clone(), request.clone(), who.clone());
        match entry(client, &who, groups.as_deref(), move |groups| {
            consent_load(
                again_ctx,
                again_ticket,
                again_request,
                again_who,
                Some(groups),
            )
        }) {
            Entry::Ask(wait) => Next::Subject(wait),
            Entry::Closed => Next::Done(Outcome::Closed(Closed::new(
                ticket.clone(),
                request.client.clone(),
                client.name().cloned(),
            ))),
            Entry::Open => Next::Done(Outcome::NeedConsent(NeedConsent::new(
                ticket.clone(),
                request.client.clone(),
                request.scopes.clone(),
                request.resource.clone(),
                client.confidential(),
                client.name().cloned(),
            ))),
        }
    })
}
