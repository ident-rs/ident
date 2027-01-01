// What the page Services asks the host for, over the services of fixtures/ or those of an answer. A test holds it to what the real one answers.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { texts } from '../fixtures/home.ts';
import { rows, service as full } from '../fixtures/services.ts';
import { host as groupsHost } from './groups-host.mjs';
import { FIRST, host as historyHost } from './history-host.mjs';

/** What homelab/ident-host answered its own test. */
export const answered = JSON.parse(readFileSync(join(import.meta.dirname, '../../ident-host/tests/services.json'), 'utf8'));
const refuse = (kind) => {
    const { status, body } = answered.find(({ body }) => body?.type === `https://ident.rs/problem/${kind}`);
    return { status, body };
};
const idOf = (bytes) => createHash('sha256').update(bytes).digest().subarray(0, 16).toString('base64url');
const pngOf = (text) => Buffer.from(text, 'base64url');
const namedIn = ({ write_up, apps, banner }) => [...[...write_up.matchAll(/\(picture:([\w-]{22})\)/g)].map(([, id]) => id), ...apps.flatMap(({ logo }) => logo ?? []), ...(banner ? [banner] : [])];
const PATH = '/api/v1/admin/services';

const wholeOf = ({ id: _, guide: __, logo: ___, ...row }) => ({ ...row, write_up: '', apps: [] });
const ours = rows.map((row, n) => (n === 0 ? { ...full, id: row.id, logo: row.logo } : { ...wholeOf(row), id: row.id, ...(row.logo && { logo: row.logo }) }));

/** `version` is null before the first is added. Each change takes it on by more than one, as there. `own` are the groups of who asks. */
export const host = (from = { version: 4, services: ours, texts }, own = ['household']) => {
    const beside = groupsHost();
    const past = historyHost({ entries: [FIRST] });
    const state = structuredClone({ ...from, pictures: {}, meant: [] });
    let made = 0;
    const changed = (more) => ((state.version = (state.version ?? 0) + 2), { status: 204, ...more });
    const tile = ({ id, name, address, description, heading, write_up, apps, logo }) => ({ id, name, address, description, heading, guide: write_up !== '' || apps.length > 0, ...(logo && { logo }) });
    const textsIn = (shown) => {
        const sections = state.texts.sections.filter(({ heading }) => shown.some((one) => one.heading === heading));
        return { ...(state.texts.write_up && { write_up: state.texts.write_up }), ...(sections.length > 0 && { sections }) };
    };
    const houses = () => { state.texts.sections = state.texts.sections.filter(({ heading }) => state.services.some((one) => one.heading === heading)); };
    const list = () => ({ ...(state.version !== null && { version: state.version }), since: past.since(), services: state.services.map((one) => ({ ...tile(one), groups: one.groups })), ...textsIn(state.services) });
    const arrange = ({ write_up, sections }) => {
        const ids = sections.flatMap(({ services }) => services);
        if (ids.length !== state.services.length || !state.services.every(({ id }) => ids.includes(id))) return refuse('malformed');
        state.services = sections.flatMap(({ heading, services }) => services.map((id) => ({ ...state.services.find((one) => one.id === id), heading })));
        state.texts = { write_up, sections: sections.flatMap(({ heading, write_up }) => (write_up === '' ? [] : [{ heading, write_up }])) };
        return changed();
    };
    const change = (method, [id, part], body) => {
        const { version, service, picture, logo } = body;
        if (method === 'POST' && id === undefined && service.name === '') return refuse('malformed');
        const at = state.services.findIndex((one) => one.id === id);
        if (id !== undefined && at < 0) return refuse('missing');
        const was = state.services[at];
        if (part === 'nobody') return was.groups.length > 0 ? refuse('changed') : ((state.meant = [...state.meant, id]), { status: 204 });
        if ((version ?? null) !== state.version) return refuse('changed');
        if (method === 'PUT' && id === undefined) return arrange(body);
        if (method === 'POST') {
            const id = `${++made}`.padStart(22, 'n');
            state.services.push({ ...service, id });
            return changed({ status: 200, body: { id } });
        }
        if (method === 'DELETE') {
            state.services.splice(at, 1);
            houses();
            return changed();
        }
        if (part === 'logo') {
            const { logo: _, ...rest } = was;
            state.services[at] = { ...rest, ...(logo !== '' && { logo: idOf(pngOf(logo)) }) };
            return changed();
        }
        if (part === 'picture') {
            const png = pngOf(picture.join(''));
            if (!namedIn(was).includes(idOf(png))) return refuse('malformed');
            (state.pictures[id] ??= []).push({ id: idOf(png), width: png.readUInt32BE(16), height: png.readUInt32BE(20) });
            return changed();
        }
        state.services[at] = { ...service, id, ...(was.logo && { logo: was.logo }) };
        state.meant = state.meant.filter((one) => one !== id);
        houses();
        return changed();
    };
    const answer = (method, url, body) => {
        const { pathname, searchParams } = new URL(url, 'https://id.example');
        if (pathname === '/api/v1/services') {
            const unseen = state.services.filter(({ id, groups }) => groups.length === 0 && !state.meant.includes(id)).map(({ id, name }) => ({ id, name }));
            const shown = state.services.filter(({ groups }) => groups.some((one) => own.includes(one)));
            return { status: 200, body: { services: shown.map(tile), ...textsIn(shown), reminders: [{ kind: 'one-passkey' }, ...(unseen.length > 0 ? [{ kind: 'unseen-services', services: unseen }] : [])] } };
        }
        if (pathname === '/api/v1/admin/history') return past.answer(method, url, body);
        if (!pathname.startsWith(PATH)) return beside.answer(method, url, body);
        const rest = pathname.slice(PATH.length + 1).split('/').filter(Boolean);
        if (method !== 'GET') return change(method, rest, method === 'DELETE' ? { version: Number(searchParams.get('version')) } : body);
        if (rest.length === 0) return { status: 200, body: list() };
        const one = state.services.find(({ id }) => id === rest[0]);
        if (one === undefined) return refuse('missing');
        const { id, logo: _, ...service } = one;
        return { status: 200, body: { version: state.version, since: past.since(), service, ...(state.pictures[id] && { pictures: state.pictures[id] }) } };
    };
    return { state, answer, log: past.log, beside: beside.state, service: (name) => state.services.find((one) => one.name === name) };
};
