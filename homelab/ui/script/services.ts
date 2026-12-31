import { send } from './api.ts';
import { bar, renewed } from './bar.ts';
import { proving, ways } from './confirm.ts';
import { editing } from './edit.ts';
import { CALM, completed, EMPTY, GOING, groupsOf, hashOf, headingsOf, isFree, LIST, MOST_APPS, mostOf, namedIn, PAGE, placeOf, textAt, viewOf } from './form.ts';
import type { Arrangement, Place, Row, Service, Shown, State } from './form.ts';
import { enlarging } from './large.ts';
import { drawn } from './logo.ts';
import { added, choosing, picks } from './picks.ts';
import { badge, pictured } from './picture.ts';
import type { Made } from './picture.ts';
import { asserted } from './proof.ts';
import { across, all, byId, copied, dropping, emptied, filled, focused, hush, lost, marked, only, say, uncovered, uncovering } from './say.ts';
import { DEVICES, logoAt, sectionsOf, UNWRITTEN } from './tiles.ts';
import type { App } from './tiles.ts';
import { preview, putAt, putText, settled, turnedTo, typedText, writing } from './write.ts';

const field = (id: string): HTMLInputElement | HTMLTextAreaElement => byId(id) as HTMLInputElement | HTMLTextAreaElement;
const check = (id: string): HTMLInputElement => byId(id) as HTMLInputElement;
const sections = byId('section') as HTMLSelectElement;
const checks = (within: ParentNode, selector: string): NodeListOf<HTMLInputElement> => within.querySelectorAll<HTMLInputElement>(selector);

let last: Shown = { me: null, listed: false, rows: [], texts: UNWRITTEN, sections: [], place: LIST, held: 'done', draft: EMPTY, typed: false, loose: false, logo: null, pictures: {}, theirs: null, sure: false, leaving: false, losing: [], last: null, proving: false, members: {}, counted: false, fields: {} };
let groups = new Set<string>();
const lines = new Map<string, HTMLElement>();
const heads = new Map<string, HTMLElement>();
type One = { id: string } | { heading: string };
let about = { heading: '' } as One;
let kept: Element | null = null;

const same = (one: Place, other: Place): boolean => one.at === other.at && one.id === other.id;

const DEVICE_NAMES = [...all('.devices label', copied('app', {}))].map((one) => one.textContent);

const NO_SECTION = copied('part', {}).querySelector('[data-heading="none"]')?.textContent ?? '';
const NEW_APP = copied('new-app', {}).textContent ?? '';

const markOf = (place: HTMLElement): string => place.dataset['picture'] ?? '';
const cards = (): HTMLElement[] => [...all('#apps > li')];
const apps = (): App[] =>
    cards().map((one, i) => ({
        name: field(`app-${i}-name`).value,
        devices: DEVICES.filter((_, n) => checks(one, '.devices input')[n]?.checked),
        link: field(`app-${i}-link`).value,
        recommended: checks(one, '.recommended input')[0]?.checked === true,
        ...(markOf(one) !== '' && { logo: markOf(one) }),
    }));
const isNew = (): boolean => sections.selectedIndex === sections.options.length - 1;
const picked = (): string => (isNew() ? field('heading').value : sections.value);
const pick = (heading: string): void => {
    const at = [...sections.options].slice(0, -1).findIndex(({ value }) => value === heading);
    sections.selectedIndex = at < 0 ? sections.options.length - 1 : at;
    field('heading').value = at < 0 ? heading : '';
    byId('other-section').hidden = at >= 0;
};
const offer = (headings: readonly string[]): void => {
    const [none, ...rest] = sections.options;
    const last = rest.pop();
    if (none === undefined || last === undefined || JSON.stringify(rest.map(({ value }) => value)) === JSON.stringify(headings)) return;
    const [had, typed] = [picked(), isNew()];
    sections.replaceChildren(none, ...headings.map((heading) => new Option(heading, heading)), last);
    if (typed && !headings.includes(had)) sections.selectedIndex = sections.options.length - 1;
    else pick(had);
};
const some = (): boolean => check('seen-some').checked;
const see = (someone: boolean): void => {
    check(someone ? 'seen-some' : 'seen-all').checked = true;
    byId('picked').hidden = !someone;
    byId('either').setAttribute('aria-invalid', 'false');
    if (someone) void presses.people();
};
const read = (): Service => ({ name: field('name').value, address: field('address').value, description: field('description').value, heading: picked(), groups: some() ? [...groups].sort() : [], write_up: typedText(), apps: apps(), ...(markOf(byId('across')) !== '' && { banner: markOf(byId('across')) }) });

// Each app keeps its card, so that a logo that is still being drawn finds it.
const numbered = (): void => {
    const of = (id: string, i: number): string => id.replace(/^app-(\d+-)?/, `app-${i}-`);
    const every = cards();
    for (const [i, card] of every.entries()) {
        for (const one of all('[id]', card)) one.id = of(one.id, i);
        for (const one of card.querySelectorAll<HTMLLabelElement>('label[for]')) one.htmlFor = of(one.htmlFor, i);
        for (const name of ['aria-describedby', 'aria-labelledby']) for (const one of all(`[${name}]`, card)) one.setAttribute(name, of(one.getAttribute(name) ?? '', i));
        for (const button of all('[data-move]', card)) {
            const end = button.dataset['move'] === '-1' ? i === 0 : i === every.length - 1;
            button.toggleAttribute('data-end', end);
            button.setAttribute('aria-disabled', String(end));
        }
    }
};
const place = (card: HTMLElement, at: number): void => {
    const rest = cards().filter((one) => one !== card);
    byId('apps').insertBefore(card, rest[at] ?? null);
    numbered();
    type();
    say('status', 'moved', { name: card.querySelector('h4')?.textContent ?? '', place: String(at + 1), count: String(rest.length + 1) });
    only(byId('status'), 'of', 'some');
    only(byId('status'), 'in', '');
};
const carded = (): HTMLElement => {
    const card = copied('app', {}).querySelector('li');
    if (card === null) throw new Error('app has no card');
    for (const button of all('[data-move]', card))
        button.addEventListener('click', () => {
            if (button.hasAttribute('data-end')) return;
            place(card, cards().indexOf(card) + Number(button.dataset['move']));
            button.focus();
        });
    card.querySelector('[data-does="remove"]')?.addEventListener('click', () => {
        card.remove();
        numbered();
        type();
        byId('app-add').focus();
    });
    marking(card, badge, card.querySelector('[data-does="mark"]'), card.querySelector('[data-does="unmark"]'));
    return card;
};
const put = (card: HTMLElement, { name, devices, link, recommended, logo }: App): void => {
    const [typed, to] = checks(card, '[type="text"]');
    if (typed !== undefined && typed.value !== name) typed.value = name;
    if (to !== undefined && to.value !== link) to.value = link;
    for (const [n, one] of checks(card, '.devices input').entries()) one.checked = devices.some((device) => device === DEVICES[n]);
    for (const one of checks(card, '.recommended input')) one.checked = recommended;
    card.dataset['picture'] = logo ?? '';
};

const drawings = new Set<Promise<boolean>>();
const waited = (drawing: Promise<boolean>): void => {
    drawings.add(drawing);
    void drawing.then(() => drawings.delete(drawing));
};
// Only the last choice counts, however long an earlier one takes.
const marking = (card: HTMLElement, draw: (file: File) => Promise<Made | null>, choose: Element | null, away: Element | null): void => {
    const input = checks(card, '[type="file"]')[0];
    let choice = 0;
    const take = (file: File | undefined): void => {
        if (file === undefined) return;
        const mine = ++choice;
        waited(presses.picture(draw(file)).then((made) => {
            if (mine !== choice || made === undefined) return true;
            if (made === null) {
                say('alert', 'unread-file', {});
                return false;
            }
            card.dataset['picture'] = made.id;
            type();
            return true;
        }));
    };
    choose?.addEventListener('click', () => input?.click());
    input?.addEventListener('change', () => {
        take(input.files?.[0]);
        // the same file can be chosen again
        input.value = '';
    });
    dropping(card, (files) => take(files[0]));
    away?.addEventListener('click', () => {
        choice++;
        card.dataset['picture'] = '';
        type();
        if (choose instanceof HTMLElement) choose.focus();
    });
};
const logos = ({ rows, place, logo }: Shown): { saved: string; now: string } => {
    const row = rows.find(({ id }) => id === place.id);
    const saved = row === undefined ? '' : logoAt(row);
    return { saved, now: logo === null ? saved : logo === '' ? '' : logo.url };
};
const dressed = (shown: Shown): void => {
    const { draft, pictures } = shown;
    const { now } = logos(shown);
    for (const [i, { name, logo }] of draft.apps.entries()) {
        const card = cards()[i];
        if (card === undefined) continue;
        const own = logo === undefined ? undefined : pictures[logo];
        const called = name.trim() || NEW_APP;
        filled(card, { name: called });
        for (const one of all('h4', card)) one.textContent = called;
        marked(card.querySelector('.mark'), draft.name, own?.at ?? now);
        only(card, 'logo', own !== undefined ? 'own' : logo !== undefined ? 'missing' : now !== '' ? 'service' : 'none');
        for (const one of all('[data-does="unmark"]', card)) one.hidden = logo === undefined;
    }
    const banner = draft.banner === undefined ? undefined : pictures[draft.banner];
    across(byId('banner-look'), banner ?? null);
    byId('banner-away').hidden = draft.banner === undefined;
    byId('banner-missing').hidden = draft.banner === undefined || banner !== undefined;
    byId('banner-alone').hidden = banner === undefined || draft.write_up.trim() !== '' || draft.apps.length > 0;
};
const fill = (service: Service): void => {
    if (JSON.stringify(read()) === JSON.stringify(service)) return;
    for (const [id, value] of [['name', service.name], ['address', service.address], ['description', service.description]] as const) if (field(id).value !== value) field(id).value = value;
    putText(service.write_up);
    if (picked() !== service.heading) pick(service.heading);
    groups = new Set(service.groups);
    if (some() !== groups.size > 0) see(groups.size > 0);
    const had = cards();
    for (const card of had.slice(service.apps.length)) card.remove();
    byId('apps').append(...service.apps.slice(had.length).map(carded));
    for (const [i, card] of cards().entries()) put(card, service.apps[i] as App);
    numbered();
    byId('across').dataset['picture'] = service.banner ?? '';
};

const made = (template: string, of: One): HTMLElement => {
    const line = copied(template, {}).querySelector('tr');
    if (line === null) throw new Error(`${template} has no line`);
    line.querySelector('button')?.addEventListener('click', () => {
        for (const menu of all('#moving, #naming')) menu.hidePopover();
        about = of;
        if ('heading' in of) (byId('named') as HTMLInputElement).value = of.heading;
        byId('named').setAttribute('aria-invalid', 'false');
        menus();
    });
    return line;
};
const written = (link: Element | null, to: Place): void => {
    if (link === null) throw new Error('no link');
    link.setAttribute('href', hashOf(to));
    if (same(last.place, to)) link.setAttribute('aria-current', 'true');
    else link.removeAttribute('aria-current');
};
const head = (heading: string): HTMLElement => {
    const shown = heads.get(heading) ?? made('part', { heading });
    heads.set(heading, shown);
    shown.dataset['heading'] = heading;
    filled(shown, { heading });
    only(shown, 'heading', heading === '' ? 'none' : 'some');
    const to: Place = { at: 'section', id: heading };
    written(shown.querySelector('a'), to);
    only(shown, 'text', textAt(last, to) ? 'some' : 'none');
    return shown;
};
const stands = (): { at: number; count: number; heading: string } => {
    const all = sectionsOf(last.rows);
    if ('heading' in about) {
        const { heading } = about;
        return { at: all.findIndex(([one]) => one === heading), count: all.length, heading };
    }
    const { id } = about;
    const [heading, own] = all.find(([, own]) => own.some((one) => one.id === id)) ?? ['', []];
    return { at: own.findIndex((one) => one.id === id), count: own.length, heading };
};
const menus = (): void => {
    const { at, count, heading } = stands();
    for (const button of all('[data-by]')) {
        const end = button.dataset['by'] === '-1' ? at <= 0 : at === count - 1;
        button.toggleAttribute('data-end', end);
        button.setAttribute('aria-disabled', String(end));
    }
    if ('heading' in about) return;
    const to = ['', ...headingsOf(last.rows)].map((one) => {
        const button = document.createElement('button');
        button.type = 'button';
        button.textContent = one === '' ? sections.options[0]?.text ?? '' : one;
        button.setAttribute('aria-pressed', String(one === heading));
        button.addEventListener('click', () => {
            byId('moving').hidePopover();
            if ('id' in about && one !== stands().heading) arrange({ does: 'put', ids: [about.id], heading: one, at: last.rows.length });
        });
        return button;
    });
    const had = byId('to').children;
    if (to.length !== had.length || to.some((one, i) => !one.isEqualNode(had[i] ?? null))) byId('to').replaceChildren(...to);
};
const opener = (): HTMLElement | null => ('id' in about ? lines.get(about.id) : heads.get(about.heading))?.querySelector('button') ?? null;
const list = (shown: Shown): void => {
    const { rows } = shown;
    written(byId('page-text'), PAGE);
    only(byId('page-text'), 'text', shown.texts.write_up === '' ? 'none' : 'some');
    const named = rows.some(({ heading }) => heading !== '') || Boolean(textAt(shown, { at: 'section', id: '' }));
    const want = sectionsOf(rows).map(([heading, own]) => [...(named ? [head(heading)] : []), ...own.map(line)]);
    const table = byId('table') as HTMLTableElement;
    const there = [...table.tBodies].flatMap(({ rows }) => [...rows]);
    if (want.flat().length !== there.length || want.flat().some((one, i) => one !== there[i])) {
        const had = document.activeElement;
        for (const body of [...table.tBodies]) body.remove();
        table.append(
            ...want.map((own) => {
                const body = document.createElement('tbody');
                body.append(...own);
                return body;
            }),
        );
        if (had instanceof HTMLElement && table.contains(had)) had.focus();
    }
    if (byId('moving').matches(':popover-open') || byId('naming').matches(':popover-open')) menus();
    table.hidden = rows.length === 0;
    byId('new-section').hidden = rows.length === 0;
    byId('nothing').hidden = rows.length > 0;
    filled(byId('count'), { count: String(rows.length) });
    only(byId('count'), 'count', rows.length === 1 ? 'one' : 'all');
};

const line = (row: Row): HTMLElement => {
    const { id, name } = row;
    const shown = lines.get(id) ?? made('row', { id });
    lines.set(id, shown);
    shown.dataset['id'] = id;
    filled(shown, { name, groups: row.groups.join(', ') });
    marked(shown.querySelector('.mark'), name, logoAt(row));
    only(shown, 'groups', row.groups.length === 0 ? 'none' : 'some');
    written(shown.querySelector('a'), { at: 'service', id });
    return shown;
};
const writes = ({ at }: Place = last.place): boolean => at === 'page' || at === 'section';
const look = (): void => {
    if (writes() || (byId('more') as HTMLDetailsElement).open) preview(last.pictures);
};

const other = (theirs: Service, draft: Service): void => {
    for (const one of all('[data-their]')) {
        const of = one.dataset['their'] as keyof Service;
        one.hidden = JSON.stringify(theirs[of]) === JSON.stringify(draft[of]);
    }
    const inWords = ({ name, devices, link, recommended, logo }: App): DocumentFragment => {
        const copy = copied('their-app', { name, link, devices: devices.map((device) => DEVICE_NAMES[DEVICES.indexOf(device)] ?? device).join(', ') });
        only(copy, 'recommended', recommended ? 'yes' : 'no');
        const own = logo === undefined ? undefined : last.pictures[logo];
        if (own === undefined) copy.querySelector('.mark')?.remove();
        else marked(copy.querySelector('.mark'), name, own.at);
        return copy;
    };
    filled(byId('theirs'), { ...theirs, write_up: theirs.write_up.replace(/^!(\[.*\])\(picture:[\w-]{22}\)/gm, '$1'), groups: theirs.groups.join(', '), apps: '' });
    across(byId('their-banner'), (theirs.banner === undefined ? undefined : last.pictures[theirs.banner]) ?? null);
    byId('their-apps').replaceChildren(...theirs.apps.map(inWords));
    for (const one of all('[data-empty]')) one.hidden = (theirs[one.dataset['empty'] as keyof Service] ?? '').length > 0;
};

const panel = (shown: Shown): void => {
    const { rows, place, held, draft, typed, logo, theirs, sure, leaving } = shown;
    byId('half').hidden = place.at === 'list';
    byId('add').classList.toggle('plain', place.at !== 'list');
    if (place.at === 'list') return;
    const row = rows.find(({ id }) => id === place.id);
    const name = row?.name ?? draft.name;
    const { saved, now } = logos(shown);
    filled(byId('title'), { name, heading: place.id });
    only(byId('title'), 'heading', place.id === '' ? 'none' : 'some');
    marked(byId('mark'), name, saved);
    for (const one of all('.grounds .mark')) marked(one, name, now);
    only(byId('logo'), 'has', logo !== null ? 'changed' : saved !== '' ? 'saved' : 'none');
    only(byId('half'), 'place', place.at);
    only(byId('half'), 'held', held);
    byId('leaving').hidden = !leaving;
    byId('theirs').hidden = theirs === null;
    byId('removing').hidden = place.at !== 'service' || held !== 'done';
    only(byId('removing'), 'sure', sure ? 'yes' : 'no');
    filled(byId('removing'), { name, section: shown.last ?? '' });
    only(byId('removing'), 'heading', shown.last === '' ? 'none' : 'some');
    byId('last').hidden = shown.last === null;
    if (held !== 'done') return;
    offer(shown.sections);
    putAt(byId(writes(place) ? 'text-place' : 'guide-place'), { most: mostOf(place), pictures: !writes(place), heading: place.at === 'section' ? 'h3' : 'h2' });
    fill(draft);
    dressed(shown);
    if (!typed) {
        pick(draft.heading);
        groups = new Set(draft.groups);
        see(groups.size > 0);
    }
    if (theirs !== null) other(theirs, draft);
    const members = new Map(Object.entries(shown.members));
    picks(byId('groups'), [...groupsOf(rows), ...members.keys()], groups);
    for (const one of all('label', byId('groups'))) {
        const count = members.get(one.querySelector('input')?.value ?? '') ?? 0;
        filled(one, { n: String(count) });
        only(one, 'people', count === 1 ? 'one' : 'more');
        for (const text of all('small', one)) text.hidden = !shown.counted;
    }
    only(byId('more'), 'guide', draft.banner === undefined ? '' : 'banner', draft.write_up.trim() === '' ? '' : 'text', draft.apps.length === 0 ? '' : 'apps');
    filled(byId('more').querySelector('summary') ?? byId('more'), { apps: String(draft.apps.length) });
    only(byId('more'), 'apps', draft.apps.length === 1 ? 'one' : 'more');
    byId('app-add').hidden = draft.apps.length >= MOST_APPS;
    byId('save').hidden = place.at !== 'new' && !typed && logo === null;
    look();
};

const draw = (shown: Shown, view = viewOf('ready', shown)): void => {
    if (!shown.typed) field('group').value = '';
    if (last.listed && last.rows !== shown.rows) renewed();
    last = shown;
    byId('admin').dataset['view'] = view;
    if (view !== 'services') for (const menu of all('[popover]', byId('admin'))) menu.hidePopover();
    for (const one of all('[data-view]', byId('admin'))) one.hidden = one.dataset['view'] !== view;
    ways(shown.me);
    bar(shown.me, '/services');
    if (view === 'services') list(shown);
    panel(view === 'services' ? shown : { ...shown, place: LIST });
    const losing = byId('losing') as HTMLDialogElement;
    const asks = view === 'services' && shown.losing.length > 0;
    filled(losing, { headings: shown.losing.map((heading) => heading || NO_SECTION).join(', ') });
    if (asks && !losing.open) losing.showModal();
    else if (!asks) losing.close();
};

export const show = (state: State, shown: Shown): void => {
    const before = { ...last, view: byId('admin').dataset['view'] };
    const view = viewOf(state, shown);
    const had = document.activeElement;
    if (view === 'proof' && before.view === 'services') kept = had?.closest('#moving, #naming') ? opener() : had;
    draw(shown, view);
    // a move that is pressed while something runs waits for it
    for (const button of all('#admin button:not(.picture, #losing button)')) button.setAttribute('aria-disabled', String((GOING.includes(state) && !button.matches('.all button, #new-section')) || button.hasAttribute('data-end')));
    if (!GOING.includes(state) && state !== 'check') emptied();
    const wrong = (shown.fields['at'] ?? '').split(' ');
    for (const one of all('[data-checked]')) one.setAttribute('aria-invalid', String(wrong.includes(one.id)));
    const calm = CALM.includes(state);
    const alarm = !calm && !['ready', 'prove', 'sure', 'leave', 'losing'].includes(state);
    if (alarm || calm) say(alarm ? 'alert' : 'status', state, shown.fields);
    else hush();
    if (state === 'moved') {
        only(byId('status'), 'of', shown.fields['name'] ? 'some' : 'none');
        only(byId('status'), 'in', shown.fields['of'] === 'section' ? '' : shown.fields['section'] ? 'some' : 'none');
    }
    if (state === 'saved' || state === 'added') only(byId('status'), 'sees', shown.fields['sees'] ?? '');
    if (state === 'written') only(byId('status'), 'of', shown.fields['of'] ?? '');
    if (view === 'proof') {
        if (state === 'prove') byId('proof-heading').focus();
        else if (wrong[0]) byId(wrong[0]).focus();
        return;
    }
    if ((state === 'check' || state === 'lost-picture') && wrong[0]) {
        for (const id of wrong) unfold(byId(id));
        return void focused(byId(wrong[0]));
    }
    if (state === 'changed') byId('theirs').scrollIntoView();
    if (view !== 'services' || alarm || state === 'losing') return;
    if (state === 'sure' || state === 'leave') return byId(state).focus();
    if (before.view === 'services' && !same(before.place, shown.place) && !shown.loose) {
        if (shown.place.at !== 'list') focused(byId('heading-of'));
        else if (!focused(before.place.at === 'new' ? byId('add') : before.place.at === 'page' ? byId('page-text') : (before.place.at === 'section' ? heads : lines).get(before.place.id)?.querySelector('a'))) focused(byId('add'));
        return;
    }
    if (before.view === 'proof' && kept !== null) {
        const back = kept;
        kept = null;
        if (focused(back)) return;
    }
    if (before.sure && !shown.sure && focused(byId('remove'))) return;
    if (before.view === 'services' && !GOING.includes(state) && lost(had)) focused(shown.place.at === 'list' ? byId('add') : byId('heading-of'));
};

const unfold = (one: HTMLElement): void => {
    turnedTo(one);
    for (let fold = one.closest('details'); fold !== null; fold = fold.parentElement?.closest('details') ?? null) fold.open = true;
};

const presses = editing({ request: send, asserted, show, draw, go: (to) => location.replace(to), at: (hash) => location.replace(hash) });

const type = (service = read()): void => {
    presses.type(service, field('group').value.trim() !== '' || unnamed() || unseen());
    uncovered();
};
const unnamed = (): boolean => isNew() && picked().trim() === '';
const unseen = (): boolean => some() && groups.size === 0;
const arrange = (change: Arrangement): void => void presses.arrange(change);

uncovering(byId('half'));
byId('form').addEventListener('input', ({ target }) => {
    if (!(target instanceof HTMLElement) || byId('groups').contains(target)) return;
    if (target.hasAttribute('aria-invalid')) target.setAttribute('aria-invalid', 'false');
    if (target === sections) {
        byId('heading').setAttribute('aria-invalid', 'false');
        byId('other-section').hidden = !isNew();
        if (isNew()) byId('heading').focus();
    }
    if (target instanceof HTMLInputElement && target.name === 'seen') see(some());
    type();
});
byId('form').addEventListener('change', ({ target }) => {
    if (!(target instanceof HTMLInputElement) || target.inputMode !== 'url') return;
    target.value = completed(target.value);
    type();
});
choosing('groups', 'group', () => groups, () => {
    byId('either').setAttribute('aria-invalid', String(unseen()));
    type();
});
byId('form').addEventListener('submit', async (event) => {
    event.preventDefault();
    if (!(await Promise.all(drawings)).every(Boolean) || !(await settled())) return;
    if (some() && field('group').value.trim() !== '' && !added('group', groups)) return unfold(byId('group'));
    byId('heading').setAttribute('aria-invalid', String(unnamed()));
    byId('either').setAttribute('aria-invalid', String(unseen()));
    if (unnamed()) return byId('heading').focus();
    if (unseen()) return byId('seen-some').focus();
    type();
    void presses.save();
});
byId('logo-choose').addEventListener('click', () => byId('logo-file').click());
const chosen = (files: FileList | null): void => {
    const file = files?.[0];
    if (file === undefined) return;
    waited(presses.choose(drawn(file)).then((read) => {
        if (!read) say('alert', 'unread-file', {});
        return read;
    }));
};
byId('logo-file').addEventListener('change', () => {
    const input = byId('logo-file') as HTMLInputElement;
    chosen(input.files);
    // the same file can be chosen again
    input.value = '';
});
dropping(byId('logo'), chosen);
marking(byId('across'), pictured, byId('banner'), byId('banner-away'));
writing(type, (file) => presses.picture(pictured(file)), () => namedIn(read()));
enlarging(byId('look'));
byId('logo-drop').addEventListener('click', () => void presses.choose(null));
byId('logo-away').addEventListener('click', () => void presses.choose(''));
byId('app-add').addEventListener('click', () => {
    const card = carded();
    byId('apps').append(card);
    numbered();
    type();
    checks(card, '[type="text"]')[0]?.focus();
});
byId('more').addEventListener('toggle', look);
byId('anyway').addEventListener('click', () => void presses.anyway());
byId('cancel').addEventListener('click', () => void presses.keep());
byId('losing').addEventListener('cancel', (event) => {
    event.preventDefault();
    void presses.keep();
});
byId('take').addEventListener('click', () => presses.take());
byId('go').addEventListener('click', () => void presses.leave());
for (const id of ['stay', 'keep']) byId(id).addEventListener('click', () => void presses.keep());
for (const id of ['remove', 'remove-now']) byId(id).addEventListener('click', () => void presses.remove());
byId('read').addEventListener('click', () => void presses.again());
byId('alert').addEventListener('click', ({ target }) => {
    if (target instanceof HTMLButtonElement) void presses.again();
});
byId('load').addEventListener('click', () => void presses.load());
byId('wide').addEventListener('click', () => only(byId('wide'), 'wide', byId('admin').classList.toggle('full') ? 'full' : 'half'));
proving(presses);

for (const button of all('[data-by]'))
    button.addEventListener('click', () => {
        if (button.getAttribute('aria-disabled') === 'true') return;
        const [of, { at, heading }] = [about, stands()];
        const to = at + Number(button.dataset['by']);
        arrange('id' in of ? { does: 'put', ids: [of.id], heading, at: to } : { does: 'shift', heading, at: to });
    });
const name = (id: string): string | null => {
    const typed = field(id).value.trim();
    const right = isFree(typed, last.rows);
    field(id).setAttribute('aria-invalid', String(!right));
    if (!right) field(id).focus();
    return right ? typed : null;
};
byId('naming').addEventListener('submit', (event) => {
    event.preventDefault();
    if (!('heading' in about)) return;
    const { heading } = about;
    const to = field('named').value.trim() === heading ? heading : name('named');
    if (to === null) return;
    byId('naming').hidePopover();
    if (to === heading) return;
    const line = head(to);
    heads.get(heading)?.replaceWith(line);
    line.querySelector('button')?.focus();
    arrange({ does: 'rename', heading, to });
});
const making = (ids: readonly string[]): void => {
    field('made').value = '';
    for (const id of ['made', 'members']) byId(id).setAttribute('aria-invalid', 'false');
    byId('members').replaceChildren(
        ...last.rows.map(({ id, name }) => {
            const copy = copied('member', { name });
            for (const input of checks(copy, 'input')) [input.value, input.checked] = [id, ids.includes(id)];
            return copy;
        }),
    );
};
byId('to-new').addEventListener('click', () => {
    if (!('id' in about)) return;
    const { id } = about;
    byId('moving').hidePopover();
    making([id]);
    const source = opener();
    byId('making').showPopover(source === null ? {} : { source });
});
byId('new-section').addEventListener('click', () => making([]));
byId('making').addEventListener('toggle', ({ newState }) => {
    if (newState !== 'open') return;
    byId('members').scrollTop = 0;
    byId('members').querySelector(':checked')?.scrollIntoView({ block: 'nearest' });
    field('made').focus();
});
for (const id of ['naming', 'making']) byId(id).addEventListener('input', ({ target }) => target instanceof HTMLElement && (target.closest('#members') ?? target).setAttribute('aria-invalid', 'false'));
byId('making').addEventListener('submit', (event) => {
    event.preventDefault();
    const heading = name('made');
    const ids = [...checks(byId('members'), ':checked')].map(({ value }) => value);
    byId('members').setAttribute('aria-invalid', String(ids.length === 0));
    if (heading === null) return;
    if (ids.length === 0) return byId('members').querySelector('input')?.focus();
    byId('making').hidePopover();
    arrange({ does: 'put', ids, heading, at: 0 });
});

let dragged: One | null = null;
let aim: Arrangement | null = null;
const aimed = (line?: HTMLElement, side = ''): void => {
    for (const one of all('#table [data-drop]')) delete one.dataset['drop'];
    if (line !== undefined) line.dataset['drop'] = side;
};
byId('table').addEventListener('dragstart', ({ target, dataTransfer }) => {
    const line = target instanceof HTMLElement ? target.closest('tr') : null;
    if (line === null || dataTransfer === null) return;
    const { id, heading } = line.dataset;
    dragged = id !== undefined ? { id } : { heading: heading ?? '' };
    dataTransfer.effectAllowed = 'move';
    dataTransfer.setData('text/plain', line.querySelector('[data-field]')?.textContent ?? '');
});
byId('table').addEventListener('dragover', (event) => {
    const over = event.target instanceof Element ? event.target.closest('tr') : null;
    const body = over?.closest('tbody');
    if (dragged === null || over === null || !body) return;
    event.preventDefault();
    const after = (one: Element): boolean => event.clientY > one.getBoundingClientRect().top + one.getBoundingClientRect().height / 2;
    const all = sectionsOf(last.rows);
    const [heading, own] = all[[...(byId('table') as HTMLTableElement).tBodies].indexOf(body)] ?? ['', []];
    if ('heading' in dragged) {
        const { heading: moved } = dragged;
        const below = after(body);
        const rest = all.filter(([one]) => one !== moved);
        const at = rest.findIndex(([one]) => one === heading);
        aim = at < 0 ? null : { does: 'shift', heading: moved, at: at + Number(below) };
        return aimed(at < 0 ? undefined : below ? body.rows[body.rows.length - 1] : body.rows[0], below ? 'after' : 'before');
    }
    const { id } = dragged;
    const below = over.dataset['id'] === undefined || after(over);
    const at = own.filter((one) => one.id !== id).findIndex((one) => one.id === over.dataset['id']);
    aim = over.dataset['id'] === id ? null : { does: 'put', ids: [id], heading, at: at + Number(below) };
    aimed(aim === null ? undefined : over, below ? 'after' : 'before');
});
byId('table').addEventListener('dragleave', ({ relatedTarget }) => {
    if (relatedTarget instanceof Node && byId('table').contains(relatedTarget)) return;
    aim = null;
    aimed();
});
byId('table').addEventListener('drop', (event) => {
    if (dragged === null) return;
    event.preventDefault();
    if (aim !== null) arrange(aim);
});
byId('table').addEventListener('dragend', () => {
    [dragged, aim] = [null, null];
    aimed();
});

let card: HTMLElement | null = null;
let spot = 0;
const spotted = (at?: HTMLElement, side = ''): void => {
    for (const one of all('#apps [data-drop]')) delete one.dataset['drop'];
    if (at !== undefined) at.dataset['drop'] = side;
};
byId('apps').addEventListener('dragstart', ({ target, dataTransfer }) => {
    card = target instanceof HTMLElement && target.matches('[draggable]') ? target.closest('li') : null;
    if (card === null || dataTransfer === null) return;
    spot = cards().indexOf(card);
    dataTransfer.effectAllowed = 'move';
    dataTransfer.setData('text/plain', card.querySelector('h4')?.textContent ?? '');
    dataTransfer.setDragImage(card, 16, 16);
});
byId('apps').addEventListener('dragover', (event) => {
    if (card === null) return;
    event.preventDefault();
    const over = event.target instanceof Element ? cards().find((one) => one.contains(event.target as Element)) : undefined;
    if (over === undefined) return;
    const { top, height } = over.getBoundingClientRect();
    const below = event.clientY > top + height / 2;
    const at = cards().filter((one) => one !== card).indexOf(over);
    spot = at < 0 ? cards().indexOf(card) : at + Number(below);
    spotted(at < 0 ? undefined : over, below ? 'after' : 'before');
});
byId('apps').addEventListener('drop', (event) => {
    if (card === null) return;
    event.preventDefault();
    if (spot !== cards().indexOf(card)) place(card, spot);
});
byId('apps').addEventListener('dragend', () => {
    card = null;
    spotted();
});

const open = (): void => {
    const to = placeOf(location.href);
    if (to !== null) void presses.open(to);
};
addEventListener('hashchange', open);
addEventListener('beforeunload', (event) => {
    if (last.typed || last.logo !== null) event.preventDefault();
});
// the browser may keep the page, but no password in it
addEventListener('pagehide', emptied);
addEventListener('pageshow', (event) => event.persisted && location.reload());
open();
void presses.load();
