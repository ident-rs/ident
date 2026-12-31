import { send } from './api.ts';
import { bar } from './bar.ts';
import { enlarging } from './large.ts';
import { prose } from './prose.ts';
import { across, all, byId, copied, filled, hush, marked, only, say } from './say.ts';
import { deviceOf, logoAt, logoOf, pictureAt, placeOf, sectionsOf, visiting } from './tiles.ts';
import type { App, Guide, Shown, State, Texts, Tile } from './tiles.ts';

const DEVICE = deviceOf(navigator.userAgent, navigator.maxTouchPoints);
const title = document.title;
let moved = false;
let left = '';
let drawn = '';
let told = '';

const linked = (copy: DocumentFragment, selector: string, to: string): void => copy.querySelector(selector)?.setAttribute('href', to);

const tile = (of: Tile): DocumentFragment => {
    const { id, name, address, description, guide } = of;
    const copy = copied('tile', { name, description });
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
    filled(byId('guide'), { name, address, description });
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

const draw = (tiles: Tile[], texts: Texts): void => {
    if (JSON.stringify([tiles, texts]) === drawn) return;
    drawn = JSON.stringify([tiles, texts]);
    byId('text').replaceChildren(...text(texts.write_up, title, 'h2'));
    byId('sections').replaceChildren(...sections(tiles, texts));
};

export const show = (state: State, { me, tiles, texts, guide: open, fields }: Shown): void => {
    const home = byId('home');
    const going = state === 'loading' || state === 'reading';
    const before = home.dataset['view'];
    const stands = state === 'reading' && me !== null && ['list', 'empty', 'guide'].includes(before ?? '');
    const view = stands ? (before ?? 'none') : state === 'guide' ? state : state === 'list' || (state === 'loading' && tiles.length > 0) ? 'list' : state === 'empty' ? state : ['busy', 'limited', 'unreachable', 'failed'].includes(state) ? 'again' : 'none';
    home.dataset['view'] = view;
    only(home, 'part', view);
    for (const one of all('[data-admin]', home)) one.hidden = one.dataset['admin'] !== (me?.admin === true ? 'yes' : 'no');
    bar(me, open !== null ? `/#${open.id}` : view === 'list' || view === 'empty' ? '#' : '', tiles);
    document.title = open === null ? title : open.name;
    if (!stands && (view === 'list' || view === 'empty')) draw(tiles, texts);
    if (!stands && view === 'guide' && open !== null) guide(open);
    if (going) say('status', state, fields);
    else if (state === view) hush();
    else say('alert', state, fields);
    if (stands || (view === before && left === (open?.id ?? ''))) return;
    if (view === 'guide') {
        scrollTo(0, 0);
        if (moved) byId('guide-heading').focus();
    } else if (moved && (view === 'list' || view === 'empty')) (document.querySelector<HTMLElement>(`#sections a[href="#${left}"]`) ?? byId('main')).focus();
    if (open !== null) left = open.id;
    else if (view === 'list') left = '';
};

const { open, again } = visiting({ request: send, show, go: (to) => location.replace(to) });
let at: string | null = null;
document.querySelector('.top a')?.setAttribute('href', '#');
// as the one of the link to the content
const visit = (): void => {
    const to = placeOf(location.href);
    if (to === null || to === at) return;
    at = to;
    void open(to);
};
enlarging(byId('write-up'));
byId('again').addEventListener('click', () => {
    moved = true;
    void again();
});
addEventListener('hashchange', () => {
    moved = true;
    visit();
});
// a page that the browser kept may be of a session that is over
addEventListener('pageshow', (event) => event.persisted && location.reload());
visit();
if (at === null) void open('');
