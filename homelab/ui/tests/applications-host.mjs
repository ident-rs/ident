// What the page Applications asks the host for, over the applications of fixtures/ or those of an answer. A test holds it to what the real one answers.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { known } from '../fixtures/applications.ts';
import { rows } from '../fixtures/groups.ts';
import { host as groupsHost } from './groups-host.mjs';
import { FIRST, host as historyHost } from './history-host.mjs';

/** What homelab/ident-host answered its own test. */
export const answered = JSON.parse(readFileSync(join(import.meta.dirname, '../../ident-host/tests/applications.json'), 'utf8'));
const refuse = (kind, reason) => {
    const { status, body } = answered.find(({ body }) => body?.type === `https://ident.rs/problem/${kind}` && body.reason === reason);
    return { status, body };
};
export const idOf = (client_id) => createHash('sha256').update(client_id).digest('base64url');
const PATH = '/api/v1/admin/';
const entersOf = ({ groups = [] }) => (groups.length > 0 ? 'groups' : 'nobody');
// what is false is not said of a passkey, and a list that is empty is not left out
const shownAs = ({ client_name, passkey_only, ...one }) => ({ ...one, resources: one.resources ?? [], ...(client_name && { client_name }), ...(passkey_only && { passkey_only }) });
const asRow = ({ fault, application, enters, ...row }) => ({ ...row, ...(enters && { enters }), ...(application && { application: shownAs(application) }), ...(fault && { fault: { reason: 'unreadable', detail: fault } }) });

const settings = { always: 'Try it.', applications: known.map(({ application, claim, values, kept, tried }) => ({ application, scope: 'openid', ...(claim && { role_claim: { name: claim, values, kept } }), steps: 'Enter {issuer}.', unknown: [], sources: [], read: '2026-12-28', tried })) };

/** `version` is null before the first is added. Each change takes it on by more than one, as there. */
export const host = (from = { version: 4, rows: rows.map(asRow) }) => {
    const beside = groupsHost();
    const past = historyHost({ entries: [FIRST] });
    const state = structuredClone({ algorithms: ['ES256', 'RS256'], device_grant: true, issuer: 'https://id.example', untold: [], ...from });
    let secrets = 0;
    const changed = () => { state.version = (state.version ?? 0) + 2; };
    const secretFor = ({ token_endpoint_auth_method: method }, had) => (method !== 'none' && had !== true ? { secret: `secret-${++secrets}` } : {});
    const wrong = ({ redirect_uris, groups }) => {
        if (!redirect_uris.every((one) => one.startsWith('https://'))) return refuse('application', 'https');
        return groups.every((one) => /^[a-z][a-z0-9-]{0,31}$/.test(one)) ? undefined : refuse('application', 'value');
    };
    const change = (method, [id, renews], version, application) => {
        const row = state.rows.find((one) => one.id === (id ?? idOf(application.client_id)));
        if (row?.declared) return refuse('application', 'declared');
        if (method !== 'POST' && row === undefined) return refuse('missing');
        if ((version ?? null) !== state.version) return refuse('changed');
        if (method === 'DELETE') {
            state.rows = state.rows.filter((one) => one !== row);
            return changed(), { status: 204 };
        }
        const had = row?.application && row.application.token_endpoint_auth_method !== 'none';
        if (renews) return had ? (changed(), { status: 200, body: secretFor(row.application) }) : refuse('application', 'public');
        if (method === 'POST' && row !== undefined) return refuse('application', 'taken');
        const no = wrong(application);
        if (no !== undefined) return no;
        if (row?.application?.passkey_only && application.passkey_only === undefined) return refuse('changed');
        const now = { id: idOf(application.client_id), declared: false, enters: entersOf(application), application: shownAs(application) };
        state.rows = row === undefined ? [...state.rows, now] : state.rows.map((one) => (one === row ? { ...now, id: row.id } : one));
        changed();
        return { status: 200, body: { id: row?.id ?? now.id, enters: now.enters, ...secretFor(application, had) } };
    };
    const answer = (method, url, body) => {
        const { pathname, searchParams } = new URL(url, 'https://id.example');
        const [what, ...rest] = pathname.slice(PATH.length).split('/');
        if (what === 'ready-applications') return { status: 200, body: settings };
        if (what === 'export' || what === 'history') return past.answer(method, url, body);
        if (what === 'untold') return { status: 200, body: { untold: state.untold } };
        if (!pathname.startsWith(`${PATH}applications`)) {
            beside.state.applications = state.rows.flatMap(({ id, declared, application }) => (application ? [{ id, declared, name: application.client_name ?? application.client_id, groups: application.groups ?? [], roles: application.role_claim?.roles.map(({ group }) => group) ?? [] }] : []));
            return beside.answer(method, url, body);
        }
        const { version, rows: applications, algorithms, signs_from, device_grant, issuer } = state;
        if (method === 'GET') return { status: 200, body: { ...(version !== null && { version }), since: past.since(), applications, algorithms, ...(signs_from && { signs_from }), device_grant, issuer } };
        return change(method, rest, method === 'DELETE' ? Number(searchParams.get('version')) : body?.version, body?.application);
    };
    return { state, answer, log: past.log, beside: beside.state, row: (client_id) => state.rows.find(({ application }) => application?.client_id === client_id) };
};
