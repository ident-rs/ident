import { send } from './api.ts';
import { bar } from './bar.ts';
import { neverKept } from './kept.ts';
import { enlarging } from './large.ts';
import { found } from './listed.ts';
import { asserted } from './proof.ts';
import { described, prose } from './prose.ts';
import { over } from './over.ts';
import { proving, ready, ways } from './proving.ts';
import { drawn as reminded } from './reminders.ts';
import { across, all, byId, copied, emptied, filled, hush, marked, only, say } from './say.ts';
import { hashOf, isSeeing, seeing } from './seeing.ts';
import { deviceOf, logoAt, logoOf, pictureAt, placeOf, sectionsOf, UNWRITTEN, visiting } from './tiles.ts';
import type { App, Eyes, Guide, Shown, State, Texts, Tile } from './tiles.ts';

const DEVICE = deviceOf(navigator.userAgent, navigator.maxTouchPoints);
const title = document.title;
let moved = false;
let left = '';
let drawn = '';
let told = '';
let seenBy = '';
// so few that nobody has to look for one
const MANY = 11;

const linked = (copy: DocumentFragment, selector: string, to: string): void => copy.querySelector(selector)?.setAttribute('href', to);

const tile = (of: Tile): DocumentFragment => {
    const { id, name, address, description, guide } = of;
    const copy = copied('tile', { name });
    for (const row of all('li', copy)) row.dataset['id'] = id;
    described(copy, description);
    marked(copy.querySelector('.mark'), name, logoAt(of));
    linked(copy, '.name', address);
    if (guide) linked(copy, '.quiet', `#${id}`);
    else copy.querySelector('.quiet')?.remove();
    return copy;
};
const text = (write_up: string, name: string, heading: 'h2' | 'h3'): DocumentFragment[] => {
    const blocks = prose(write_up, {}, heading);
    if (blocks.length === 0) return [];
    const copy = copied('text-of', { name });
    const [place, more] = [copy.querySelector('div'), copy.querySelector('button')];
    if (place === null || more === null) throw new Error('no place for a text');
    place.append(...blocks);
    const turn = (open: boolean): void => {
        place.classList.toggle('open', open);
        more.setAttribute('aria-expanded', `${open}`);
        only(more, 'open', `${open}`);
    };
    turn(false);
    more.addEventListener('click', () => {
        turn(!place.classList.contains('open'));
        if (place.classList.contains('open')) return;
        // the browser keeps where the text was scrolled to
        place.scrollTop = 0;
        place.scrollIntoView({ block: 'nearest' });
    });
    place.addEventListener('scroll', () => place.scrollTop > 0 && turn(true));
    new ResizeObserver(() => {
        const cut = place.scrollHeight > place.clientHeight + 1;
        place.classList.toggle('cut', cut);
        more.hidden = !cut && !place.classList.contains('open');
    }).observe(place);
    return [copy];
};
const sections = (tiles: Tile[], texts: Texts): DocumentFragment[] =>
    sectionsOf(tiles).map(([heading, own], i) => {
        const copy = copied('section', { heading });
        for (const one of all('[data-heading]', copy)) one.hidden = one.dataset['heading'] !== (heading !== '' ? 'own' : i > 0 ? 'other' : '');
        copy.querySelector('.tiles')?.before(...text(texts.sections.find((one) => one.heading === heading)?.write_up ?? '', heading || (copy.querySelector('[data-heading="other"]')?.textContent ?? ''), 'h3'));
        copy.querySelector('.tiles')?.append(...own.map(tile));
        return copy;
    });

const app = (one: App, of: Guide): DocumentFragment => {
    const { name, devices, link, recommended } = one;
    const copy = copied('app', { name });
    marked(copy.querySelector('.mark'), of.name, logoOf(one, of));
    linked(copy, 'a', link);
    for (const one of all('[data-device]', copy)) if (!devices.some((device) => device === one.dataset['device'])) one.remove();
    for (const [i, one] of all('[data-device]', copy).entries()) if (i > 0) one.before(', ');
    if (!recommended) copy.querySelector('.recommended')?.remove();
    return copy;
};
const guide = (of: Guide): void => {
    if (JSON.stringify(of) === told) return;
    told = JSON.stringify(of);
    const { id, name, address, description, write_up, apps, pictures } = of;
    filled(byId('guide'), { name, address });
    described(byId('guide'), description);
    marked(byId('guide-mark'), name, logoAt(of));
    const banner = pictures.find((one) => one.id === of.banner);
    across(byId('banner'), banner === undefined ? null : { ...banner, at: pictureAt(id, banner) });
    byId('open').setAttribute('href', address);
    const here = apps.filter(({ devices }) => devices.some((device) => device === DEVICE));
    const rest = apps.filter((one) => !here.includes(one));
    byId('apps').hidden = apps.length === 0;
    byId('no-app').hidden = here.length > 0;
    byId('here').replaceChildren(...here.map((one) => app(one, of)));
    byId('others').hidden = rest.length === 0;
    (byId('others') as HTMLDetailsElement).open = false;
    byId('rest').replaceChildren(...rest.map((one) => app(one, of)));
    byId('write-up').replaceChildren(...prose(write_up, Object.fromEntries(pictures.map((one) => [one.id, { ...one, at: pictureAt(id, one) }]))));
};

let standing: Tile[] = [];
const sought = (id: string): string => (byId(id) as HTMLInputElement).value;
/** How many of them are left, where something is looked for. */
const counted = (id: string, asked: string, n: number, of: number): void => {
    filled(byId(id), { n: `${n}`, all: `${of}` });
    only(byId(id), 'found', asked.trim() === '' ? '' : n > 0 ? 'some' : 'none');
};
const seek = (): void => {
    const asked = sought('find');
    const left = new Set(found(standing, ({ name, description, heading }) => `${name} ${description} ${heading}`, asked).map(({ id }) => id));
    for (const one of all('#sections .tiles > li')) one.hidden = !left.has(one.dataset['id'] ?? '');
    for (const one of all('#sections > section')) one.hidden = one.querySelector('.tiles > li:not([hidden])') === null;
    byId('sections').classList.toggle('sought', asked.trim() !== '');
    counted('matches', asked, left.size, standing.length);
};
const draw = (tiles: Tile[], texts: Texts): void => {
    if (JSON.stringify([tiles, texts]) === drawn) return;
    drawn = JSON.stringify([tiles, texts]);
    standing = tiles;
    byId('text').replaceChildren(...text(texts.write_up, title, 'h2'));
    byId('sections').replaceChildren(...sections(tiles, texts));
    byId('finding').hidden = tiles.length < MANY;
    if (tiles.length < MANY) (byId('find') as HTMLInputElement).value = '';
    seek();
};

let others: readonly Eyes[] = [];
const choices = (): void => {
    const asked = sought('as-find');
    const left = found(others, ({ kind, name, username }) => `${name} ${username} ${kind}`, asked);
    byId('as-list').replaceChildren(
        ...left.map((one) => {
            const copy = copied('eyes', { name: one.name, username: one.username });
            only(copy, 'kind', one.kind);
            linked(copy, 'a', hashOf(one));
            return copy;
        }),
    );
    counted('as-matches', asked, left.length, others.length);
};

const STANDING: readonly string[] = ['list', 'empty', 'guide', 'as'];
const SILENT: readonly State[] = ['list', 'empty', 'guide', 'as', 'seen', 'prove'];
const GOING: readonly State[] = ['loading', 'reading', 'waiting', 'checking'];

const viewOf = (state: State, { tiles, kept, as }: Shown): string => {
    const some = (as?.one?.tiles ?? tiles).length > 0;
    if (kept || state === 'seen' || (state === 'loading' && some)) return some ? 'list' : 'empty';
    if (as !== null && as.prover !== null) return 'none';
    if (state === 'list' || state === 'empty' || state === 'guide' || state === 'as') return state;
    return ['busy', 'limited', 'unreachable', 'failed'].includes(state) ? 'again' : 'none';
};

export const show = (state: State, shown: Shown): void => {
    const { me, tiles, texts, reminders, guide: open, as, fields } = shown;
    const home = byId('home');
    const before = home.dataset['view'];
    const proof = as !== null && as.prover !== null;
    const proved = byId('proof-heading').checkVisibility();
    moved ||= proved;
    const stands = (state === 'reading' || proof) && me !== null && STANDING.includes(before ?? '');
    const view = stands ? (before ?? 'none') : viewOf(state, shown);
    const one = as?.one ?? null;
    home.dataset['view'] = view;
    only(home, 'part', view);
    for (const part of all('section[data-view="proof"]')) part.hidden = !proof;
    if (proof) ways(as.prover);
    lay(proof);
    bar(me, open !== null ? `/#${open.id}` : as === null && (view === 'list' || view === 'empty') ? '#' : '', ...(as === null ? [tiles] : []));
    document.title = open === null ? title : open.name;
    if (!stands) {
        for (const part of all('[data-admin]', home)) part.hidden = part.dataset['admin'] !== (me?.admin === true && as === null ? 'yes' : 'no');
        reminded(reminders, (id) => void dismiss(id));
        byId('seen-by').hidden = one === null;
        filled(byId('seen-by'), { name: one?.name ?? '' });
        if (view === 'list' || view === 'empty') draw(one?.tiles ?? tiles, one?.texts ?? texts);
        if (view === 'guide' && open !== null) guide(open);
        others = as?.all ?? [];
        choices();
        byId('as-partly').hidden = as?.whole !== false;
    }
    for (const button of all('section[data-view="proof"] button')) button.setAttribute('aria-disabled', `${GOING.includes(state)}`);
    for (const id of ['own-password', 'own-code']) byId(id).setAttribute('aria-invalid', `${state === 'check' && fields['at'] === id}`);
    if (!GOING.includes(state) && state !== 'check') emptied();
    if (SILENT.includes(state)) hush();
    else say(GOING.includes(state) ? 'status' : 'alert', state, fields);
    if (state === 'check') byId(fields['at'] ?? 'alert').focus();
    else if (proof && !proved) ready();
    const by = one === null ? '' : hashOf(one);
    if (stands || proof || (view === before && left === (open?.id ?? '') && seenBy === by)) return;
    if (seenBy !== by) {
        (byId('find') as HTMLInputElement).value = '';
        seek();
    }
    seenBy = by;
    if (view === 'guide') {
        scrollTo(0, 0);
        if (moved) byId('guide-heading').focus();
    } else if (view === 'as' && moved) byId('as-heading').focus();
    else if (one !== null && moved) byId('seen-by-heading').focus();
    else if (moved && (view === 'list' || view === 'empty')) (document.querySelector<HTMLElement>(`#sections a[href="#${left}"]`) ?? byId('main')).focus();
    if (open !== null) left = open.id;
    else if (view === 'list') left = '';
};

const lay = over(() => preview.no());
const go = (to: string): void => location.replace(to);
const { open, dismiss, leave } = visiting({ request: send, show, go });
let at: string | null = null;
document.querySelector('.top a')?.setAttribute('href', '#');
// as the one of the link to the content
const visit = (again = false): void => {
    const to = isSeeing(location.hash) ? location.hash : placeOf(location.href);
    if (to === null || (to === at && !again)) return;
    at = to;
    const me = leave();
    if (isSeeing(to)) return void preview.see(to, me);
    preview.leave();
    void open(to);
};
const preview = seeing({
    request: send,
    asserted,
    show: (state, shown) => show(state, { tiles: [], texts: UNWRITTEN, reminders: [], guide: null, kept: false, ...shown }),
    go,
    back: () => go('#'),
});
proving(preview);
addEventListener('pagehide', emptied);
byId('find').addEventListener('input', seek);
byId('as-find').addEventListener('input', choices);
enlarging(byId('write-up'));
byId('again').addEventListener('click', () => {
    moved = true;
    visit(true);
});
addEventListener('hashchange', () => {
    moved = true;
    visit();
});
neverKept();
visit();
if (at === null) void open('');
