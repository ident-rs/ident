// What the page People asks the host for, over the people of fixtures/ or those of an answer. A test holds it to what the real one answers.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { me, people } from '../fixtures/admin.ts';
import { host as groupsHost, userOf } from './groups-host.mjs';

/** What homelab/ident-host answered its own test. */
export const answered = JSON.parse(readFileSync(join(import.meta.dirname, '../../ident-host/tests/people.json'), 'utf8'));
const refuse = (kind, more = {}) => {
    const { status, body } = answered.find(({ body }) => body?.type === `https://ident.rs/problem/${kind}`);
    return { status, body: { ...body, ...more } };
};
const done = { status: 204 };
const given = (body) => ({ status: 200, body });
const sorted = (all) => JSON.stringify([...all].sort());
const EVENTS = { name: 'name-changed', groups: 'groups-changed', end: 'end-changed', email: 'email-changed', vouch: 'email-vouched', disable: 'disabled', enable: 'enabled', open: 'opened', link: 'admin-link-issued' };

/** `more` is what the host knows of each besides the list: their passkeys, codes, sessions and history. */
export const host = ({ users = people.map(userOf), stored = ['finance', 'guests', 'household'], more = {}, messages = [], now = 1_795_000_000, own = me.id } = {}) => {
    const groups = groupsHost({ stored, users, services: [], applications: [], messages: [] });
    const { state } = groups;
    const beside = new Map(users.map(({ id }) => [id, structuredClone(more[id] ?? { passkeys: [], codes_left: 8, sessions: [], past: [] })]));
    let made = 0;
    let letters = structuredClone(messages);
    const unknown = (names) => names.filter((name) => !stored.includes(name));
    const note = (id, event) => beside.get(id).past.unshift({ at: now, event, actor: own });
    const out = (one) => {
        delete one.seen;
        beside.get(one.id).sessions = [];
    };
    const whole = ({ passkey: _, codes: __, held, end, seen, invited_until, ...one }) => {
        const { passkeys, codes_left, codes_made } = beside.get(one.id);
        return { ...one, email_verified: one.email_proof !== 'none', ...(held && { held }), ...(end !== undefined && { end }), passkeys, codes_left, ...(codes_made && { codes_made }), ...(seen && { seen }), ...(invited_until && { invited_until }) };
    };
    const link = (one) => {
        if (one.standing === 'pending') one.invited_until = now + 7 * 24 * 3600;
        return `/link#${one.id.padEnd(22, 'x').slice(0, 22)}.${'k'.repeat(43)}`;
    };
    const taken = (email, id) => state.users.some((one) => one.email === email && one.id !== id);
    const invite = ({ delivery, vouched, role, end, ...one }) => {
        if (unknown(one.groups).length > 0) return refuse('group', { names: unknown(one.groups) });
        if (taken(one.email) || state.users.some(({ username }) => username === one.username)) return refuse('taken');
        const id = `new-${++made}`;
        const fresh = { id, ...one, email_proof: vouched ? 'vouched' : 'none', role, standing: 'pending', passkey: false, pair: false, codes: false, ...(end && { end }) };
        state.users.push(fresh);
        beside.set(id, { passkeys: [], codes_left: 0, sessions: [], past: [] });
        note(id, 'invited');
        const at = link(fresh);
        return given({ id, ...(delivery === 'copy' && { link: at }) });
    };
    const change = (one, what, body) => {
        const { from } = body;
        const event = () => (note(one.id, EVENTS[what]), done);
        const admin = one.role === 'admin';
        switch (what) {
            case 'name':
                if (from !== one.name && body.name !== one.name) return refuse('changed');
                one.name = body.name;
                return event();
            case 'groups': {
                const names = unknown(body.groups.filter((name) => !from.includes(name)));
                if (names.length > 0) return refuse('group', { names });
                if (sorted(from) !== sorted(one.groups)) return refuse('changed');
                one.groups = [...body.groups].sort();
                return event();
            }
            case 'end':
                if (admin && body.end !== null) return refuse('forbidden');
                if (from !== (one.end ?? null)) return refuse('changed');
                if (body.end === null) delete one.end;
                else one.end = body.end;
                return event();
            case 'email':
                if (taken(body.email, one.id)) return refuse('taken');
                if (from !== one.email) return refuse('changed');
                Object.assign(one, { email: body.email, email_proof: body.vouched ? 'vouched' : 'none' });
                delete one.invited_until;
                out(one);
                return event();
            case 'vouch':
                if (body.email !== one.email) return refuse('changed');
                one.email_proof = 'vouched';
                return event();
            case 'role':
                if (body.role === one.role) return done;
                if (admin && state.users.filter(({ role }) => role === 'admin').length === 1) return refuse('last-admin');
                if (from !== one.role) return refuse('changed');
                one.role = body.role;
                if (body.role === 'admin') {
                    delete one.end;
                    out(one);
                    note(one.id, 'sessions-revoked');
                }
                return done;
            case 'disable':
                one.standing = 'disabled';
                delete one.invited_until;
                out(one);
                return event();
            case 'enable':
                one.standing = beside.get(one.id).passkeys.length > 0 || one.pair ? 'active' : 'pending';
                return event();
            case 'open':
                if (!one.held) return done;
                if (one.standing !== 'disabled') delete one.held;
                return event();
            case 'link':
                if (one.standing === 'disabled' || one.held || (body.delivery === 'mail' && one.standing !== 'pending')) return refuse('forbidden');
                event();
                return body.delivery === 'mail' ? (link(one), done) : given({ link: link(one) });
            default:
                return refuse('missing');
        }
    };
    const person = (method, id, what, session, body) => {
        const one = state.users.find((one) => one.id === id);
        if (method === 'DELETE' && what === undefined) {
            state.users = state.users.filter((other) => other !== one);
            return done;
        }
        if (one === undefined) return refuse('missing');
        const { sessions, past } = beside.get(id);
        if (method === 'GET') return given(what === undefined ? whole(one) : what === 'sessions' ? { sessions } : { entries: past });
        if (method !== 'DELETE') return change(one, what, body);
        if (session === undefined) {
            out(one);
            delete one.invited_until;
            note(id, 'sessions-revoked');
            return done;
        }
        if (!sessions.some((there) => there.id === session)) return refuse('missing');
        beside.get(id).sessions = sessions.filter((there) => there.id !== session);
        if (sessions.length === 1) delete one.seen;
        note(id, 'session-revoked');
        return done;
    };
    const message = (method, id, body) => {
        if (method === 'GET') return given({ messages: letters });
        if (method === 'DELETE') {
            letters = letters.filter((one) => one.id !== id);
            return done;
        }
        const { to } = body;
        const names = unknown(to.group !== undefined ? [to.group] : (to.several?.groups ?? []));
        if (names.length > 0) return refuse('group', { names });
        const one = { id: `letter-${++made}`, by: own, sent: now, ...body };
        letters = [...letters, one];
        return given({ id: one.id });
    };
    const answer = (method, url, body = {}) => {
        const [what, id, part, session] = new URL(url, 'https://id.example').pathname.slice('/api/v1/'.length).replace(/^admin\//, '').split('/');
        if (what === 'account') return given({ id: me.id, name: me.name, username: me.username, role: 'admin', passkeys: [{ id: 'own', label: 'Phone', added: 1 }], pair: true });
        if (what === 'groups') return groups.answer(method, url, body);
        if (what === 'applications') return given({ issuer: 'https://id.example', algorithms: ['ES256'], device_grant: true, version: 1, applications: [] });
        if (what === 'backup') return given({ nightly: true, last: now, overdue: false });
        if (what === 'messages') return message(method, id, body);
        if (what !== 'users') return done;
        if (id === undefined) return method === 'POST' ? invite(body) : given({ users: state.users });
        return person(method, id, part, session, body);
    };
    return { state, beside, answer, messages: () => letters };
};
