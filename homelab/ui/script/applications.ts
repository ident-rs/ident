import { send } from './api.ts';
import { bar } from './bar.ts';
import { proving, ways } from './confirm.ts';
import { connecting } from './connect.ts';
import { affected, anew, baseOf, CALM, EMPTY, entryOf, GOING, groupsOf, hashOf, LIST, linesOf, mended, nameOf, placeOf, stepsOf, viewOf } from './entry.ts';
import type { Application, Draft, Made, Place, Row, Shown, State } from './entry.ts';
import { completed } from './form.ts';
import { added, choosing, picks } from './picks.ts';
import { asserted } from './proof.ts';
import { all, byId, copied, emptied, filled, focused, hush, lost, marked, only, say, time, uncovered, uncovering } from './say.ts';

const field = (id: string): HTMLInputElement | HTMLTextAreaElement => byId(id) as HTMLInputElement | HTMLTextAreaElement;
const check = (id: string): HTMLInputElement => byId(id) as HTMLInputElement;
const select = (id: string): HTMLSelectElement => byId(id) as HTMLSelectElement;
const word = (id: string, fields: Readonly<Record<string, string>> = {}): string => copied(id, fields).textContent ?? '';

let last: Shown = { me: null, listed: false, rows: [], issuer: '', algorithms: [], devices: false, place: LIST, draft: EMPTY, typed: false, theirs: null, known: 'reading', made: null, sure: null, leaving: false, proving: false, people: null, counted: false, untold: null, fields: {} };
let groups = new Set<string>();
const lines = new Map<string, HTMLElement>();
let kept: Element | null = null;

const same = (one: Place, other: Place): boolean => one.at === other.at && one.id === other.id;
const calledOf = ({ application }: Row): string => (application === null ? word('unnamed') : nameOf(application));
const entersOf = ({ enters, application }: Pick<Row, 'enters' | 'application'>): string => (enters === 'everybody' ? word('everybody') : application?.groups?.join(', ') || word('nobody'));

const TEXTS = [['address', 'address'], ['name', 'name'], ['redirects', 'redirects'], ['client-id', 'client_id'], ['after', 'after'], ['logout', 'logout'], ['claim', 'claim']] as const;
const TICKS = [['logout-session', 'logout_session'], ['refresh', 'refresh'], ['device', 'device_grant'], ['no-pkce', 'pkce_optional'], ['unasked', 'preauthorized']] as const;
const roles = (): HTMLElement[] => [...all('#roles > li')];
const read = (): Draft => ({
    ...last.draft,
    ...(Object.fromEntries(TEXTS.map(([id, name]) => [name, field(id).value])) as Pick<Draft, (typeof TEXTS)[number][1]>),
    ...(Object.fromEntries(TICKS.map(([id, name]) => [name, check(id).checked])) as Pick<Draft, (typeof TICKS)[number][1]>),
    secret: check('with-secret').checked,
    method: select('method').value,
    alg: select('alg').value,
    groups: [...groups].sort(),
    roles: roles().map((line) => {
        const [group, value] = line.querySelectorAll('input');
        return { group: group?.value ?? '', value: value?.value ?? '' };
    }),
});
const role = (): HTMLElement => {
    const line = copied('role', {}).querySelector('li');
    if (line === null) throw new Error('role has no line');
    line.querySelector('button')?.addEventListener('click', () => {
        line.remove();
        type();
        byId('role-add').focus();
    });
    return line;
};
const options = (box: HTMLSelectElement, from: number, end: number, wanted: readonly [value: string, name: string][]): void => {
    const [first, rest] = [[...box.options].slice(0, from), end === 0 ? [] : [...box.options].slice(-end)];
    const now = [...box.options].slice(from, box.options.length - end);
    if (JSON.stringify(now.map(({ value, text }) => [value, text])) !== JSON.stringify(wanted)) box.replaceChildren(...first, ...wanted.map(([value, name]) => new Option(name, value)), ...rest);
};
const fill = (draft: Draft): void => {
    for (const [id, name] of TEXTS) if (field(id).value !== draft[name]) field(id).value = draft[name];
    for (const [id, name] of TICKS) check(id).checked = draft[name];
    check(draft.secret ? 'with-secret' : 'without-secret').checked = true;
    const algorithms = [...new Set([...last.algorithms, draft.alg])];
    options(select('alg'), 0, 0, algorithms.map((alg) => [alg, alg]));
    [select('alg').value, select('method').value] = [draft.alg, draft.method];
    const had = roles();
    for (const line of had.slice(draft.roles.length)) line.remove();
    byId('roles').append(...draft.roles.slice(had.length).map(role));
    for (const [i, line] of roles().entries())
        for (const [n, input] of [...line.querySelectorAll('input')].entries()) {
            const part = n === 0 ? 'group' : 'value';
            input.id = `role-${i}-${part}`;
            input.setAttribute('aria-label', input.placeholder);
            const value = draft.roles[i]?.[part] ?? '';
            if (input.value !== value) input.value = value;
        }
    groups = new Set(draft.groups);
};

const line = (row: Row): HTMLElement => {
    const { id, enters, application, fault } = row;
    const shown = lines.get(id) ?? copied('row', {}).querySelector('tr');
    if (shown === null) throw new Error('row has no line');
    lines.set(id, shown);
    filled(shown, { name: calledOf(row), client_id: application?.client_id ?? '', groups: entersOf(row) });
    only(shown, 'enters', fault === '' ? (enters ?? '') : '');
    only(shown, 'fault', fault === '' ? '' : 'yes');
    only(shown, 'untold', last.untold?.some(({ client_id }) => client_id === application?.client_id) ? 'yes' : '');
    const link = shown.querySelector('a');
    const to: Place = { at: 'application', id };
    link?.setAttribute('href', hashOf(to));
    if (same(last.place, to)) link?.setAttribute('aria-current', 'true');
    else link?.removeAttribute('aria-current');
    return shown;
};
const list = ({ rows }: Shown): void => {
    const table = byId('clients') as HTMLTableElement;
    const had = document.activeElement;
    const parts = (['added', 'declared'] as const).map((part) => [part, rows.filter(({ declared }) => declared === (part === 'declared'))] as const).filter(([, own]) => own.length > 0);
    const bodies = parts.map(([part, own]) => {
        const body = document.createElement('tbody');
        if (parts.length > 1 || part === 'declared') {
            const heading = copied('part', {});
            only(heading, 'part', part);
            body.append(heading);
        }
        body.append(...own.map(line));
        return body;
    });
    for (const body of [...table.tBodies]) body.remove();
    table.append(...bodies);
    if (had instanceof HTMLElement && table.contains(had)) had.focus({ preventScroll: true });
    table.hidden = rows.length === 0;
    byId('nothing').hidden = rows.length > 0;
    filled(byId('count'), { count: String(rows.length) });
    only(byId('count'), 'count', rows.length === 1 ? 'one' : 'all');
};

const entered = ({ client_id, secret }: Made): Record<string, string> => ({ client_id, secret, issuer: last.issuer, discovery: `${last.issuer}/.well-known/openid-configuration` });
const sheet = (made: Made | null): void => {
    const box = byId('sheet-of');
    filled(box, made === null ? {} : { name: made.name, ...entered(made) });
    only(box, 'secret', made?.secret ? 'yes' : 'no');
    only(box, 'again', made?.again ? 'yes' : 'no');
    only(box, 'steps', made?.ready ? 'yes' : '');
    only(box, 'tried', made?.ready?.tried === false ? 'no' : '');
    only(box, 'closed', made?.closed ? 'yes' : '');
    byId('steps').replaceChildren(
        ...(made?.ready ? stepsOf(made.ready.steps, made.address, last.issuer) : []).map((words) => {
            const step = document.createElement('li');
            step.append(
                ...words.map(({ text, code }) => {
                    if (!code) return text;
                    const one = document.createElement('code');
                    one.textContent = text;
                    return one;
                }),
            );
            return step;
        }),
    );
};
const facts = (one: Application): Record<string, string> => ({ name: nameOf(one), redirects: one.redirect_uris.join('\n'), after: one.post_logout_redirect_uris.join('\n'), logout: one.backchannel_logout_uri ?? '', alg: one.id_token_signed_response_alg });

const other = (theirs: Draft, draft: Draft): void => {
    const [now, here] = [entryOf(theirs), entryOf(draft)];
    const more = ({ client_name: _, redirect_uris: __, groups: ___, ...rest }: Application): string => JSON.stringify(rest);
    const is: Record<string, boolean> = { name: now.client_name === here.client_name, redirects: linesOf(theirs.redirects).join() === linesOf(draft.redirects).join(), groups: now.groups?.join() === here.groups?.join(), more: more(now) === more(here) };
    for (const one of all('[data-their]')) one.hidden = is[one.dataset['their'] ?? ''] === true;
    filled(byId('theirs'), { ...facts(now), groups: now.groups?.join(', ') || word('nobody') });
};
const form = (shown: Shown): void => {
    const { place, draft, known, theirs, people, counted } = shown;
    const isNew = place.at === 'new';
    options(select('ready'), 1, 1, typeof known === 'string' ? [] : known.map(({ application }) => [application.client_id, nameOf(application)]));
    select('ready').value = draft.ready ?? '-';
    only(byId('form'), 'known', isNew && typeof known === 'string' ? known : '');
    byId('picked').hidden = draft.ready === null;
    const ready = isNew && typeof known !== 'string' ? (known.find(({ application }) => application.client_id === draft.ready) ?? null) : null;
    byId('from-ready').hidden = ready === null;
    const home = byId(ready === null ? 'basics-place' : 'ready-place');
    if (byId('basics').parentElement !== home) home.append(byId('basics'));
    only(byId('more'), 'from', ready === null ? 'none' : 'ready');
    filled(byId('more').querySelector('summary') ?? byId('more'), { ready: ready === null ? '' : nameOf(ready.application) });
    fill(draft);
    check('client-id').readOnly = !isNew;
    byId('client-id-note').hidden = !isNew;
    byId('how').hidden = !draft.secret;
    byId('with').hidden = !draft.secret;
    byId('device').closest('p')?.toggleAttribute('hidden', !shown.devices && !draft.device_grant);
    byId('logout-session').closest('p')?.toggleAttribute('hidden', draft.logout.trim() === '');
    byId('claim-of').hidden = draft.roles.length === 0;
    byId('keeps').hidden = ready?.kept !== true;
    byId('role-add').hidden = draft.roles.length >= 8;
    const names = groupsOf(shown);
    picks(byId('groups'), names, groups);
    for (const one of all('label', byId('groups'))) {
        const n = (people ?? []).filter((person) => person.groups.includes(one.querySelector('input')?.value ?? '')).length;
        filled(one, { n: String(n) });
        only(one, 'people', n === 1 ? 'one' : 'more');
        for (const text of all('small', one)) text.hidden = !counted;
    }
    if (byId('known-groups').children.length !== names.length) byId('known-groups').replaceChildren(...names.map((name) => new Option(name, name)));
    byId('none-yet').hidden = groups.size > 0 || !isNew;
    byId('theirs').hidden = theirs === null;
    if (theirs !== null) other(theirs, draft);
    const row = isNew ? undefined : shown.rows.find(({ id }) => id === place.id);
    byId('anew').hidden = !anew(row, draft);
    byId('save').hidden = isNew ? draft.ready === null : !shown.typed && !mended(row, shown.algorithms);
    only(byId('save'), 'typed', isNew || shown.typed ? 'yes' : 'no');
};

const panel = (shown: Shown): void => {
    const { rows, place, draft, made, sure, leaving, people, counted } = shown;
    byId('half').hidden = place.at === 'list';
    byId('add').classList.toggle('plain', place.at !== 'list');
    // before anything can hide it: what is shown once is not left in the page
    sheet(place.at === 'list' ? null : made);
    if (place.at === 'list') return;
    const row = rows.find(({ id }) => id === place.id);
    const application = row?.application ?? null;
    const name = made?.name ?? (row === undefined ? draft.name || draft.client_id : calledOf(row));
    filled(byId('title'), { name, client_id: application?.client_id ?? made?.client_id ?? '' });
    marked(byId('mark'), name, '');
    only(byId('half'), 'place', place.at);
    only(byId('half'), 'made', made === null ? 'no' : 'yes');
    byId('leaving').hidden = !leaving;
    only(byId('leaving'), 'left', made?.secret ? 'secret' : 'form');
    const declared = row?.declared === true;
    byId('fault').hidden = !row?.fault;
    filled(byId('fault'), { fault: application === null ? word('unreadable') : (row?.fault ?? '') });
    byId('closed').hidden = row?.enters !== 'nobody' || row.fault !== '' || draft.groups.length > 0;
    only(byId('closed'), 'of', declared ? 'file' : 'page');
    byId('declared').hidden = !declared;
    byId('editing').hidden = declared || (place.at === 'application' && application === null);
    if (declared && application !== null) {
        filled(byId('declared'), { ...facts(application), groups: entersOf(row) });
        only(byId('declared'), 'kind', application.token_endpoint_auth_method === 'none' ? 'no' : 'yes');
        only(byId('declared'), 'has', application.post_logout_redirect_uris.length > 0 ? 'after' : '', application.backchannel_logout_uri === undefined ? '' : 'logout');
    }
    const untold = (shown.untold ?? []).filter(({ client_id }) => client_id === application?.client_id);
    byId('untold').hidden = untold.length === 0;
    if (untold[0] !== undefined) {
        const { account, at, why } = untold[0];
        filled(byId('untold'), { who: untold.length > 1 ? word('several', { n: String(untold.length) }) : (people?.find(({ id }) => id === account)?.name ?? word('somebody')), at: time(at) });
        only(byId('untold'), 'why', why);
    }
    const removing = byId('removing');
    removing.hidden = place.at !== 'application' || declared;
    const own = application?.groups ?? [];
    const n = affected(people ?? [], own);
    filled(removing, { name, groups: own.join(', '), n: word('several', { n: String(n) }) });
    only(removing, 'who', own.length === 0 ? 'nobody' : !counted || n === 0 ? 'all' : n === 1 ? 'one' : 'some');
    only(removing, 'sure', sure ?? 'no');
    if (application === null || application.token_endpoint_auth_method === 'none') byId('renewing').hidden = true;
    if (!declared) form(shown);
};

const draw = (shown: Shown, view = viewOf('ready', shown)): void => {
    if (!same(last.place, shown.place)) {
        field('group').value = '';
        for (const id of ['more', 'new-group']) (byId(id) as HTMLDetailsElement).open = false;
        byId('half').scrollTop = 0;
    }
    last = shown;
    byId('admin').dataset['view'] = view;
    for (const one of all('[data-view]', byId('admin'))) one.hidden = one.dataset['view'] !== view;
    ways(shown.me);
    bar(shown.me, '/applications');
    if (view === 'applications') list(shown);
    panel(view === 'applications' ? shown : { ...shown, place: LIST });
};

const unfold = (one: HTMLElement): void => {
    for (let fold = one.closest('details'); fold !== null; fold = fold.parentElement?.closest('details') ?? null) fold.open = true;
};

export const show = (state: State, shown: Shown): void => {
    const before = { ...last, view: byId('admin').dataset['view'] };
    const view = viewOf(state, shown);
    const had = document.activeElement;
    if (view === 'proof' && before.view === 'applications') kept = had;
    draw(shown, view);
    for (const button of all('#admin button')) button.setAttribute('aria-disabled', String(GOING.includes(state)));
    if (!GOING.includes(state) && state !== 'check') emptied();
    const wrong = (shown.fields['at'] ?? '').split(' ').filter(Boolean);
    for (const one of all('[data-checked]')) one.setAttribute('aria-invalid', String(wrong.includes(one.id)));
    for (const rule of all('.rule[id]')) {
        rule.dataset['own'] ??= rule.textContent ?? '';
        const said = state === 'refused' && wrong.some((id) => rule.id === `${id}-rule`) ? (shown.fields['detail'] ?? '') : rule.dataset['own'];
        if (rule.textContent !== said) rule.textContent = said;
    }
    const calm = CALM.includes(state);
    const alarm = !calm && !['ready', 'prove', 'sure', 'leave'].includes(state);
    if (state === 'refused' && wrong.length > 0) say('alert', 'check', {});
    else if (alarm || calm) say(alarm ? 'alert' : 'status', state, shown.fields['name'] === '' ? { ...shown.fields, name: word('this') } : shown.fields);
    else hush();
    if (view === 'proof') {
        if (state === 'prove') byId('proof-heading').focus();
        else if (wrong[0]) byId(wrong[0]).focus();
        return;
    }
    if (wrong[0]) {
        for (const id of wrong) unfold(byId(id));
        if (state === 'check' || state === 'refused') focused(byId(wrong[0]));
        return;
    }
    if (view !== 'applications') return;
    if (before.made === null && shown.made !== null) return void focused(byId('enter'));
    if (alarm) return;
    if (state === 'leave') return byId('leave').focus();
    if (state === 'sure') return byId(`sure-${shown.sure ?? 'remove'}`).focus();
    if (before.view === 'applications' && !same(before.place, shown.place)) {
        if (shown.place.at !== 'list') focused(byId('heading-of'));
        else if (!focused(lines.get(before.place.id)?.querySelector('a'))) focused(byId('add'));
        return;
    }
    if (before.view === 'proof' && kept !== null) {
        const back = kept;
        kept = null;
        if (focused(back)) return;
    }
    if (before.sure !== null && shown.sure === null && focused(byId(before.sure))) return;
    if (before.view === 'applications' && !GOING.includes(state) && lost(had)) focused(shown.place.at === 'list' ? byId('add') : byId('heading-of'));
};

const presses = connecting({ request: send, asserted, show, draw, go: (to) => location.replace(to), at: (hash) => location.replace(hash) });
const type = (): void => {
    presses.type(read());
    uncovered();
};

uncovering(byId('half'));
byId('form').addEventListener('input', ({ target }) => {
    if (target === byId('ready')) return presses.pick(select('ready').value);
    if (!(target instanceof HTMLElement) || target === byId('group') || byId('groups').contains(target)) return;
    type();
});
byId('form').addEventListener('change', ({ target }) => {
    if (target === byId('address')) field('address').value = baseOf(field('address').value);
    else if (target === byId('logout')) field('logout').value = completed(field('logout').value);
    else if (target instanceof HTMLTextAreaElement) target.value = linesOf(target.value).map(completed).join('\n');
    else return;
    type();
});
choosing('groups', 'group', () => groups, type);
byId('role-add').addEventListener('click', () => {
    byId('roles').append(role());
    type();
    roles().at(-1)?.querySelector('input')?.focus();
});
byId('form').addEventListener('submit', (event) => {
    event.preventDefault();
    if (field('group').value.trim() !== '' && !added('group', groups)) return unfold(byId('group'));
    type();
    void presses.save();
});
byId('take').addEventListener('click', () => presses.take());
byId('go').addEventListener('click', () => presses.leave());
byId('stay').addEventListener('click', () => presses.keep());
for (const button of all('[data-keep]')) button.addEventListener('click', () => presses.keep());
for (const id of ['renew', 'renew-now']) byId(id).addEventListener('click', () => void presses.renew());
for (const id of ['remove', 'remove-now']) byId(id).addEventListener('click', () => void presses.remove());
byId('kept').addEventListener('click', () => presses.kept());
byId('known').addEventListener('click', () => void presses.known());
for (const button of all('[data-copy]'))
    button.addEventListener('click', () => {
        const text = last.made === null ? '' : (entered(last.made)[button.dataset['copy'] ?? ''] ?? '');
        void navigator.clipboard.writeText(text).then(() => presses.said('copied'), () => presses.said('uncopied'));
    });
byId('alert').addEventListener('click', ({ target }) => {
    if (target instanceof HTMLButtonElement) void presses.again();
});
byId('load').addEventListener('click', () => void presses.load());
byId('wide').addEventListener('click', () => only(byId('wide'), 'wide', byId('admin').classList.toggle('full') ? 'full' : 'half'));
proving(presses);

const open = (): void => {
    const to = placeOf(location.href);
    if (to !== null) presses.open(to);
};
addEventListener('hashchange', open);
addEventListener('beforeunload', (event) => {
    if (last.typed || last.made?.secret) event.preventDefault();
});
// the browser may keep the page, but not the secret or a password in it
addEventListener('pagehide', () => {
    presses.forget();
    emptied();
});
addEventListener('pageshow', (event) => event.persisted && location.reload());
open();
void presses.load();
