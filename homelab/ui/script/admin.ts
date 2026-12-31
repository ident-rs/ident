import { send } from './api.ts';
import { addressOf, choiceOf, isNarrow, KINDS, narrowed, NONE, offered, PLAIN, sectionsOf, sorted, twiceIn, WAYS } from './arrange.ts';
import type { Choice, Column, Kind, Way } from './arrange.ts';
import { bar } from './bar.ts';
import { proving, ways } from './confirm.ts';
import { enteredBy } from './entry.ts';
import { managing } from './manage.ts';
import { anew, CALM, dayOf, endOf, GOING, hasJoined, isGroup, isOver, LIST, offeredOf, placeOf, sameGroups, statusOf, strangeOf, viewOf } from './people.ts';
import type { Entry, Part, Person, Place, Row, Shown, State } from './people.ts';
import { added, choosing, picks } from './picks.ts';
import { asserted } from './proof.ts';
import { renaming } from './rename.ts';
import { all, byId, copied, emptied, filled, focused, hush, initials, lost, only, say, time, uncovered, uncovering } from './say.ts';

const field = (id: string): HTMLInputElement => byId(id) as HTMLInputElement;
const FIELDS = ['name', 'email', 'last-day', 'in-name', 'in-username', 'in-email', 'in-group', 'group', 'own-password', 'own-code'];
const PARTS: readonly Part[] = ['access', 'sign-in', 'history', 'account'];

let choice: Choice = PLAIN;
const folded = new Set<string>();

let groups = new Set<string>();
let invited = new Set<string>();

let last: Shown = { me: null, listed: false, rows: [], next: null, place: LIST, part: 'access', live: 'reading', past: 'reading', older: null, named: null, applications: 'reading', link: null, sure: false, all: false, left: false, proving: false, fields: {} };
let shows: Person | null = null;
const lines = new Map<string, { shown: HTMLElement; row: Row | null; from: string }>();
const parts = new Map<string, HTMLElement>();
let came: Element | null = null;
let kept: Element | null = null;

const rowOf = ({ rows, place }: Shown): Row | undefined => (place.at === 'person' ? rows.find(({ id }) => id === place.id) : undefined);
const same = (one: Place, other: Place): boolean => one.at === other.at && one.id === other.id;

const made = (template: string, tag: string): HTMLElement => {
    const found = copied(template, {}).querySelector<HTMLElement>(tag);
    if (found === null) throw new Error(`${template} has no ${tag}`);
    return found;
};
const pressed = (button: Element, on: boolean): void => button.setAttribute('aria-pressed', String(on));

const line = (row: Row, under: string): HTMLElement => {
    const { id, username, person, read } = row;
    const key = `${under} ${id}`;
    const had = lines.get(key) ?? { shown: made('row', 'tr'), row: null, from: '' };
    const { shown } = had;
    const place: Place = { at: 'person', id };
    const from = `${same(last.place, place)} ${addressOf(place, choice)}`;
    if (had.row === row && had.from === from) return shown;
    lines.set(key, { shown, row, from });
    filled(shown, { name: person?.name ?? username, username, email: person?.email ?? '' });
    only(shown, 'read', read);
    only(shown, 'standing', person === null ? '' : statusOf(person));
    only(shown, 'role', person?.admin ? 'admin' : '');
    only(shown, 'none', person !== null && person.groups.length === 0 ? 'groups' : '');
    const link = shown.querySelector('a');
    const box = shown.querySelector<HTMLElement>('.in');
    if (link === null || box === null) throw new Error('row has no link or no groups');
    link.setAttribute('href', addressOf(place, choice));
    if (same(last.place, place)) link.setAttribute('aria-current', 'true');
    else link.removeAttribute('aria-current');
    toggles(box, person?.groups ?? []);
    for (const button of all('button', box)) {
        pressed(button, choice.group.includes(button.dataset['word'] ?? ''));
        button.tabIndex = -1;
    }
    return shown;
};

const toggles = (box: HTMLElement, words: readonly string[]): void => {
    if (box.dataset['words'] === words.join(' ')) return;
    box.dataset['words'] = words.join(' ');
    box.replaceChildren(
        ...words.map((word) => {
            const button = made('which-one', 'button');
            only(button, 'word', word);
            for (const name of all('[data-name]', button)) name.textContent = word === NONE ? '' : word;
            button.dataset['word'] = word;
            return button;
        }),
    );
};

const put = (box: HTMLElement, want: readonly Element[]): void => {
    const stay = new Set(want);
    for (const one of [...box.children]) if (!stay.has(one)) one.remove();
    let next = box.firstElementChild;
    for (const one of want) {
        if (one === next) next = one.nextElementSibling;
        else box.insertBefore(one, next);
    }
};

const table = (sections: ReturnType<typeof sectionsOf>): void => {
    const head = byId('rows').querySelector('thead');
    if (head === null) throw new Error('rows has no head');
    const had = document.activeElement;
    const bodies = sections.map(([word, rows]) => {
        const under = `${choice.by} ${word}`;
        const body = parts.get(under) ?? document.createElement('tbody');
        parts.set(under, body);
        const seen = rows.map((row) => line(row, under));
        if (choice.by === 'none') return put(body, seen), body;
        const heading = body.querySelector<HTMLElement>('[data-fold]')?.closest('tr') ?? made('heading', 'tr');
        const button = heading.querySelector<HTMLElement>('button');
        const group = choice.by === 'group' && isGroup(word) ? word : '';
        only(heading, 'word', group === '' ? word || 'unread' : '');
        filled(heading, { group, n: String(rows.length) });
        if (button !== null) button.dataset['fold'] = under;
        button?.setAttribute('aria-expanded', String(!folded.has(under)));
        put(body, [heading, ...(folded.has(under) ? [] : seen)]);
        return body;
    });
    put(byId('rows'), [head, ...bodies]);
    if (had instanceof HTMLElement && had !== document.activeElement && byId('rows').contains(had)) had.focus({ preventScroll: true });
    for (const button of all('[data-column]')) {
        const { sort, down } = choice;
        if (button.dataset['column'] === sort) button.parentElement?.setAttribute('aria-sort', down ? 'descending' : 'ascending');
        else button.parentElement?.removeAttribute('aria-sort');
    }
};

const chips = (rows: readonly Row[]): void => {
    const counts = Object.fromEntries(KINDS.map((kind) => [kind, offered(rows, choice, kind)])) as Record<Kind, Map<string, number>>;
    toggles(byId('groups-menu'), [...counts.group.keys()]);
    toggles(byId('chosen'), choice.group);
    for (const button of all('.narrow [data-kind]')) {
        const [kind, word] = [button.dataset['kind'] as Kind, button.dataset['word'] ?? ''];
        const n = counts[kind].get(word);
        button.hidden = n === undefined;
        filled(button, { n: String(n ?? 0) });
        pressed(button, choice[kind].includes(word));
    }
    for (const box of all('.sorts > span')) box.hidden = [...box.children].every((one) => (one as HTMLElement).hidden);
    byId('which').hidden = counts.group.size === 0;
    pressed(byId('everybody'), !isNarrow(choice));
    byId('everybody').hidden = !isNarrow(choice) && [...all('.sorts > span')].every((box) => box.hidden);
    for (const button of all('#ways button')) {
        const way = button.dataset['by'] as Way;
        button.hidden = way !== 'none' && way !== choice.by && counts[way].size === 0;
        pressed(button, way === choice.by);
    }
    byId('way').hidden = choice.by === 'none' && WAYS.every((way) => counts[way].size === 0);
    only(byId('way'), 'now', choice.by);
};

// the count is a live region, so it is touched only when it says something else
const count = (rows: readonly Row[], seen: readonly Row[], sections: ReturnType<typeof sectionsOf>, more: boolean): void => {
    const narrow = isNarrow(choice);
    const twice = twiceIn(sections);
    const said = [narrow, seen.length, rows.length, twice, more].join(' ');
    const box = byId('count');
    if (box.dataset['said'] === said) return;
    box.dataset['said'] = said;
    filled(box, { seen: String(seen.length), count: String(rows.length), twice: String(twice) });
    only(box, 'narrow', narrow ? 'yes' : '');
    only(box, 'more', more ? 'yes' : '');
    only(box, 'one', rows.length === 1 && !more ? 'yes' : 'no');
    only(box, 'twice', twice > 0 ? 'yes' : '');
};

const list = ({ rows, next, all: asks, left }: Shown): void => {
    const named = rows.filter(({ username }) => username !== '');
    const seen = narrowed(sorted(named, choice), choice);
    const sections = sectionsOf(seen, choice);
    table(sections);
    chips(named);
    count(named, seen, sections, next !== null);
    byId('invite').setAttribute('href', addressOf({ at: 'invite', id: '' }, choice));
    byId('close').setAttribute('href', addressOf(LIST, choice));
    byId('nobody').hidden = seen.length > 0;
    byId('more').hidden = next === null;
    const unread = named.filter(({ read }) => read === 'unread').length;
    byId('rest').hidden = unread === 0;
    filled(byId('rest'), { count: String(unread) });
    const held = named.filter(({ person }) => person?.held).length;
    byId('held').hidden = held === 0 && !left && !asks;
    filled(byId('held'), { count: String(held) });
    only(byId('held'), 'sure', asks ? 'yes' : 'no');
    only(byId('held'), 'some', held > 0 ? 'yes' : 'no');
    only(byId('held'), 'more', next === null ? '' : 'yes');
};

let writing: ReturnType<typeof setTimeout> | undefined;
const write = (): void => {
    clearTimeout(writing);
    window.history.replaceState(null, '', addressOf(last.place, choice));
};
const choose = (to: Partial<Choice>): void => {
    choice = { ...choice, ...to };
    list(last);
    write();
};

const choices = (box: 'groups' | 'in-groups', chosen: ReadonlySet<string>): void => {
    picks(byId(box), offeredOf(last), chosen);
    const strange = strangeOf(chosen, last);
    filled(byId(`${box}-new`), { groups: strange.join(', ') });
    byId(`${box}-new`).hidden = strange.length === 0;
};
const access = (person: Person): void => {
    choices('groups', groups);
    byId('save').hidden = sameGroups(groups, person.groups);
};

const entry = ({ at, event, actor, client, asked }: Entry, { rows, place }: Shown): DocumentFragment => {
    const nameOf = (id: string): string => rows.find((row) => row.id === id)?.username || id;
    const copy = copied('entry', { at: time(at), actor: actor === null ? '' : nameOf(actor), client, target: asked === null ? '' : nameOf(asked.target) });
    const word = (name: string, of: string): string => (copy.querySelector(`[data-${name}="${CSS.escape(of)}"]`) === null ? 'other' : of);
    only(copy, 'event', word('event', event));
    only(copy, 'action', asked === null ? '' : word('action', asked.action));
    only(copy, 'actor', actor === null ? 'command' : actor === place.id ? 'self' : 'somebody');
    return copy;
};
const history = (shown: Shown): void => {
    const { past, older } = shown;
    only(byId('part-history'), 'past', typeof past === 'string' ? past : past.length === 0 ? 'none' : 'some');
    byId('past').replaceChildren(...(typeof past === 'string' ? [] : past).map((one) => entry(one, shown)));
    byId('older').hidden = older === null;
};

// what somebody can enter by the groups that are saved
const enters = ({ groups, standing, held }: Person, applications: Shown['applications']): void => {
    const names = typeof applications === 'string' ? [] : enteredBy(groups, applications);
    for (const line of all('.enters')) line.replaceChildren(copied('enters', { names: names.join(', ') }));
    only(byId('person'), 'enters', typeof applications === 'string' ? applications : names.length === 0 ? 'none' : 'some');
    only(byId('person'), 'can', standing === 'active' && !held ? 'now' : 'later');
};

const panel = (shown: Shown): void => {
    const { me, place, part, live, link, sure } = shown;
    const half = byId('half');
    half.hidden = place.at === 'list';
    half.setAttribute('aria-labelledby', place.at === 'invite' ? 'invite-heading' : 'person-heading');
    byId('invite').classList.toggle('plain', place.at !== 'list');
    byId('inviting').hidden = place.at !== 'invite';
    byId('person').hidden = place.at !== 'person';
    if (place.at === 'list') return;
    for (const box of all('[data-link]')) {
        box.hidden = link === null || box.dataset['link'] !== place.at;
        filled(box, { link: box.hidden ? '' : (link ?? '') });
    }
    if (place.at === 'invite') {
        byId('in').hidden = link !== null;
        choices('in-groups', invited);
        return;
    }
    const row = rowOf(shown);
    const person = row?.person ?? null;
    const username = row?.username ?? '';
    filled(byId('person'), {
        name: person?.name ?? (username === '' ? place.id : username),
        email: person?.email ?? '',
        username,
        mark: initials(person?.name ?? username),
        codes: String(person?.ways?.codes_left ?? ''),
        places: String(live.length),
        link: link ?? '',
        end: person === null || person.end === null ? '' : time(person.end),
    });
    only(byId('person'), 'read', row?.read ?? 'waiting');
    byId('deleting').hidden = username === '' || (row?.read !== 'missing' && (person === null || part !== 'account'));
    only(byId('deleting'), 'sure', sure ? 'yes' : 'no');
    only(byId('person'), 'own', place.id === me?.id ? 'yes' : 'no');
    only(byId('person'), 'leaves', person !== null && hasJoined(person) ? 'yes' : 'no');
    called(person?.name ?? null, place.id);
    if (person === null) return;
    const begun = anew(shows, person);
    shows = person;
    if (begun.groups) groups = new Set(person.groups);
    if (begun.email) {
        field('email').value = person.email;
        field('theirs').checked = true;
    }
    if (begun.end) field('last-day').value = person.end === null ? '' : dayOf(person.end);
    if (begun.person) field('group').value = '';
    only(byId('part-account'), 'proof', person.proof);
    only(byId('facts'), 'standing', statusOf(person));
    only(byId('facts'), 'then', person.standing);
    only(byId('person'), 'held', person.held ? 'yes' : 'no');
    only(byId('facts'), 'role', person.admin ? 'admin' : 'member');
    only(byId('person'), 'live', typeof live === 'string' ? live : live.length === 0 ? 'none' : live.length === 1 ? 'one' : 'some');
    only(byId('person'), 'off', person.standing === 'disabled' ? 'yes' : 'no');
    only(byId('person'), 'over', isOver(person) ? 'yes' : 'no');
    byId('ends').hidden = person.end === null;
    byId('until').hidden = person.admin;
    byId('no-end').hidden = person.end === null;
    byId('make').hidden = person.held || person.standing === 'disabled' || person.standing === 'ended' || link !== null;
    only(byId('person'), 'joined', hasJoined(person) ? 'yes' : 'no');
    only(byId('person'), 'pair', person.pair ? 'yes' : 'no');
    for (const one of PARTS) {
        const tab = byId(`tab-${one}`);
        tab.setAttribute('aria-selected', String(one === part));
        tab.tabIndex = one === part ? 0 : -1;
        byId(`part-${one}`).hidden = one !== part;
    }
    access(person);
    enters(person, shown.applications);
    only(byId('part-history'), 'role', person.admin ? 'admin' : 'member');
    history(shown);
    byId('methods').hidden = person.ways === null;
    byId('no-passkeys').hidden = person.passkey;
    byId('passkeys').replaceChildren(...(person.ways?.passkeys ?? []).map(({ label, added }) => copied('passkey', { label, added: time(added) })));
    byId('sessions').replaceChildren(
        ...(typeof live === 'string' ? [] : live).map(({ created, last_seen, method }) => {
            const copy = copied('session', { created: time(created), seen: time(last_seen) });
            only(copy, 'by', method);
            return copy;
        }),
    );
};

const draw = (shown: Shown, view = viewOf('ready', shown)): void => {
    last = shown;
    if (shown.place.id !== shows?.id) shows = null;
    byId('admin').dataset['view'] = view;
    for (const one of all('[data-view]', byId('admin'))) one.hidden = one.dataset['view'] !== view;
    ways(shown.me);
    bar(shown.me, '/admin');
    if (view === 'people') list(shown);
    panel(view === 'people' ? shown : { ...shown, place: LIST });
};

const headingOf = ({ place }: Shown): HTMLElement => byId(place.at === 'invite' ? 'invite-heading' : 'person-heading');
const isLineOf = (link: Element | null, id: string): boolean => link?.getAttribute('href') === addressOf({ at: 'person', id }, choice);
const moved = (from: Place, shown: Shown): void => {
    if (shown.place.at !== 'list') focused(headingOf(shown));
    else if (from.at === 'invite' ? focused(byId('invite')) : isLineOf(came, from.id) && focused(came)) return;
    else if (!focused([...all('#rows tbody a')].find((link) => isLineOf(link, from.id)))) focused(byId('filter'));
};

export const show = (state: State, shown: Shown): void => {
    const before = { ...last, view: byId('admin').dataset['view'] };
    const view = viewOf(state, shown);
    if (view === 'proof' && before.view === 'people') kept = document.activeElement;
    const had = document.activeElement;
    const doubt = shown.fields['doubt'];
    if (shows !== null && doubt !== undefined) shows = { ...shows, ...(doubt === 'email' ? { email: '' } : { end: -1 }) };
    draw(shown, view);
    if (state === 'renamed' && shown.fields['username'] === rowOf(shown)?.username) saved();
    const about = shown.fields['about'] ?? '';
    const chosen = shown.fields['chosen'];
    if (state === 'changed' && chosen !== undefined) {
        groups = new Set(chosen.split(' ').filter(Boolean));
        chose();
    }
    for (const button of all('#admin button:not(.narrow button, table button)')) button.setAttribute('aria-disabled', String(GOING.includes(state)));
    if (!GOING.includes(state) && state !== 'check') emptied();
    const wrong = (shown.fields['at'] ?? '').split(' ');
    for (const id of FIELDS) field(id).setAttribute('aria-invalid', String(wrong.includes(id)));
    if (state === 'invited' || state === 'mailed' || state === 'invite-unmailed' || state === 'invite-lost') blank();
    const alarm = !CALM.includes(state) && state !== 'ready' && state !== 'prove' && state !== 'sure' && state !== 'sure-all';
    if (alarm || CALM.includes(state)) say(alarm ? 'alert' : 'status', state, shown.fields);
    else hush();
    if (state === 'changed') only(byId('alert'), 'none', shown.fields['groups'] ? '' : 'groups');
    if (state === 'ended' || state === 'moved' || state === 'enabled' || state === 'opened') {
        const of = shown.rows.find(({ username }) => username === shown.fields['username'])?.person;
        only(byId('status'), 'joined', of && !of.held && !hasJoined(of) ? 'no' : 'yes');
    }
    if (alarm && about !== '') byId('alert').prepend(copied('about', { username: about }));
    const { opened, failed, old, unclear, rest, seconds } = shown.fields;
    if (view === 'none' && opened) byId('alert').prepend(copied('so-far', { opened }));
    for (const box of [byId('alert'), byId('status')]) {
        only(box, 'old', old ? 'yes' : '');
        only(box, 'failed', failed ? 'yes' : '');
        only(box, 'unclear', unclear ? 'yes' : '');
        only(box, 'rest', rest ? 'yes' : '');
        only(box, 'wait', seconds ? 'yes' : '');
    }

    if (view === 'proof') {
        if (state === 'prove') byId('proof-heading').focus();
        else if (wrong[0]) field(wrong[0]).focus();
        return;
    }
    const faulty = FIELDS.find((id) => wrong.includes(id));
    if (faulty !== undefined) return void focused(field(faulty));
    if (view !== 'people' || alarm) return;
    if (before.view === 'people' && !same(before.place, shown.place)) return moved(before.place, shown);
    if (before.view === 'proof' && kept !== null) {
        const back = kept;
        kept = null;
        if (focused(back)) return;
    }
    if (state === 'sure') focused(byId('sure'));
    else if (state === 'sure-all') focused(byId('all-sure'));
    else if (before.sure && !shown.sure) focused(byId('delete'));
    else if (before.all && !shown.all) focused(byId('open-all'));
    else if (state === 'linked' || state === 'invited') focused([...all('[data-copy]')].find((one) => one.checkVisibility()));
    else if (before.view === 'people' && !GOING.includes(state) && lost(had)) {
        if (shown.place.at !== 'list') focused(headingOf(shown));
        else if (state === 'all-opened') focused(byId('filter'));
    }
};

const { called, saved } = renaming((name) => void presses.change({ does: 'name', name }));
const presses = managing({
    request: send,
    asserted,
    show,
    draw: (shown) => {
        const from = last.place;
        const had = document.activeElement;
        draw(shown);
        if (!same(from, shown.place)) moved(from, shown);
        else if (shown.place.at !== 'list' && lost(had)) focused(headingOf(shown));
    },
    go: (to) => location.replace(to),
    at: (hash) => location.replace(addressOf(placeOf(new URL(hash, location.href).href) ?? LIST, choice)),
    origin: location.origin,
});

const blank = (): void => {
    (byId('in') as HTMLFormElement).reset();
    invited = new Set();
};
const chose = (): void => {
    if (shows !== null) access(shows);
    uncovered();
};
uncovering(byId('half'));
choosing('groups', 'group', () => groups, chose);
choosing('in-groups', 'in-group', () => invited, () => choices('in-groups', invited));

field('filter').addEventListener('input', () => {
    choice = { ...choice, find: field('filter').value };
    list(last);
    // a browser may refuse to write each letter
    clearTimeout(writing);
    writing = setTimeout(write, 300);
});
byId('everybody').addEventListener('click', () => {
    field('filter').value = '';
    choose({ ...PLAIN, by: choice.by, sort: choice.sort, down: choice.down });
});
byId('admin').addEventListener('click', ({ target }) => {
    const button = target instanceof Element ? target.closest<HTMLElement>('.narrow button, #rows :is(button, a)') : null;
    if (button === null) return;
    const { kind, word, by, column, fold } = button.dataset;
    if (button instanceof HTMLAnchorElement) came = button;
    else if (kind !== undefined && word !== undefined) {
        const had = choice[kind as Kind];
        choose({ [kind]: had.includes(word) ? had.filter((one) => one !== word) : [...had, word] });
        byId('everybody').parentElement?.scrollTo(0, 0);
        if (lost(button) && !focused([...all('#chosen button')].find((one) => one.dataset['word'] === word))) focused(byId('everybody'));
    } else if (by !== undefined) {
        choose({ by: by as Way });
        byId('ways').hidePopover();
    } else if (column !== undefined) choose({ sort: column as Column, down: choice.sort === column && !choice.down });
    else if (fold !== undefined) {
        if (!folded.delete(fold)) folded.add(fold);
        list(last);
    }
});
byId('more').addEventListener('click', () => void presses.more());
for (const id of ['older', 'past-again']) byId(id).addEventListener('click', () => void presses.past());
byId('rest-again').addEventListener('click', () => void presses.rest());
byId('load').addEventListener('click', () => void presses.load());
for (const button of all('[data-again]')) button.addEventListener('click', () => void presses.again());
byId('wide').addEventListener('click', () => {
    const full = byId('admin').classList.toggle('full');
    only(byId('wide'), 'wide', full ? 'full' : 'half');
});
for (const [i, part] of PARTS.entries()) {
    byId(`tab-${part}`).addEventListener('click', () => void presses.part(part));
    byId(`tab-${part}`).addEventListener('keydown', ({ key }) => {
        const step = key === 'ArrowRight' ? 1 : key === 'ArrowLeft' ? PARTS.length - 1 : 0;
        const to = PARTS[(i + step) % PARTS.length];
        if (step === 0 || to === undefined) return;
        void presses.part(to);
        byId(`tab-${to}`).focus();
    });
}
byId('save').addEventListener('submit', (event) => {
    event.preventDefault();
    void presses.change({ does: 'groups', from: shows?.groups ?? [], groups: [...groups].sort() });
});
byId('undo').addEventListener('click', () => {
    groups = new Set(shows?.groups);
    chose();
    byId('tab-access').focus();
});
byId('moving').addEventListener('submit', (event) => {
    event.preventDefault();
    void presses.change({ does: 'email', email: field('email').value, vouched: field('theirs').checked });
});
byId('until').addEventListener('submit', (event) => {
    event.preventDefault();
    void presses.change({ does: 'until', end: endOf(field('last-day').value) ?? 0 });
});
byId('vouch').addEventListener('click', () => void presses.change({ does: 'vouch', email: rowOf(last)?.person?.email ?? '' }));
byId('no-end').addEventListener('click', () => void presses.change({ does: 'until', end: null }));
for (const button of all('[data-does]')) button.addEventListener('click', () => void presses.change({ does: button.dataset['does'] as 'link' | 'end' | 'enable' | 'open' | 'disable' | 'delete' }));
for (const id of ['keep', 'not-all']) byId(id).addEventListener('click', () => presses.keep());
for (const id of ['open-all', 'open-each']) byId(id).addEventListener('click', () => void presses.openAll());
if (document.documentElement.dataset['mails'] === undefined) {
    for (const button of all('[data-mail]')) button.remove();
    for (const button of all('[value="copy"]')) button.classList.remove('plain');
}
byId('in').addEventListener('submit', (event) => {
    event.preventDefault();
    if (field('in-group').value.trim() !== '' && !added('in-group', invited)) return;
    const by = event.submitter instanceof HTMLButtonElement && event.submitter.value === 'copy' ? 'copy' : 'mail';
    const [name, username, email] = ['in-name', 'in-username', 'in-email'].map((id) => field(id).value);
    void presses.invite({ name: name ?? '', username: username ?? '', email: email ?? '', vouched: field('in-theirs').checked, admin: field('in-admin').checked, groups: [...invited].sort() }, by);
});
proving(presses);
for (const button of all('[data-copy]')) button.addEventListener('click', () => void navigator.clipboard.writeText(last.link ?? '').then(() => presses.said('copied'), () => presses.said('uncopied')));

const open = (): void => {
    const to = placeOf(location.href);
    if (to === null) return;
    choice = choiceOf(location.href);
    if (field('filter').value !== choice.find) field('filter').value = choice.find;
    if (last.listed) list(last);
    void presses.open(to);
};
addEventListener('hashchange', open);
// the browser may keep the page, but not the link or a password in it
addEventListener('pagehide', () => {
    presses.forget();
    emptied();
});
addEventListener('pageshow', (event) => event.persisted && location.reload());
open();
void presses.load();
