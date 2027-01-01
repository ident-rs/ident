import { EMPTY, headingsOf, NEW, PAGE } from '../script/form.ts';
import type { Row, Service } from '../script/form.ts';
import { GROUP_RULE } from '../script/group.ts';
import type { Many } from '../script/regroup.ts';
import { crowded, differences, hidden, movedTo, NONE, removed, ruleOf, savedAs, WORDS } from '../script/served.ts';
import type { Shown } from '../script/served.ts';
import { logoAt } from '../script/tiles.ts';
import type { App } from '../script/tiles.ts';
import { limited, TOLD, UNCONFIRMED } from '../script/told.ts';
import type { Said } from '../script/told.ts';
import { me, people } from './admin.ts';
import { guide, pictured, texts, tiles } from './home.ts';

const seen = [[], ['household'], ['household', 'guests'], [], ['household'], [], ['network-keepers']];
export const rows: Row[] = tiles.map((tile, i) => ({ ...tile, groups: seen[i] ?? [] }));

const { id, guide: _, logo: __, pictures: ___, ...rest } = guide;
export const service: Service = { ...rest, groups: ['household'] };
const [app, ...apps] = pictured.apps as [App, ...App[]];
const dressed: Service = { ...service, banner: pictured.banner ?? '', apps: [app, ...apps.map(({ logo: _, ...one }) => one)] };

const names = ['guests', 'household', 'network-keepers'];
const list: Shown = { ...NONE, me, is: 'ready', rows, texts, sections: headingsOf(rows), groups: names.map((name) => ({ name, defined: true, declared: false, people: 2, services: [], applications: [], messages: 0 })), people, unseen: rows.filter(({ groups }) => groups.length === 0).map((one) => one.id) };
const at = (place: Shown['place'], from: Service, more: Partial<Shown> = {}): Shown => ({ ...list, place, from, draft: from, cards: from.apps.map((_, n) => n), ...more });
const said = (text: string, is: Said['is'] = 'done', again = false): Partial<Shown> => ({ said: { text, is, again } });
const one = at({ at: 'service', id }, dressed, { kept: pictured.pictures });
const draft: Service = { ...dressed, description: 'The photos of the **whole family**, on `photos` at home', groups: ['guests'] };
const typed: Shown = { ...one, draft };
const chosen: Shown = { ...one, logo: { png: '', url: `${logoAt(guide)}&chosen` } };
const blank = at(NEW, EMPTY);
const added: Shown = { ...blank, draft, cards: one.cards, logo: chosen.logo };
const about = at({ at: 'section', id: 'Household' }, { ...EMPTY, write_up: texts.sections[1]?.write_up ?? '' });
const welcome = at(PAGE, { ...EMPTY, write_up: texts.write_up });
const shorter: Shown = { ...welcome, draft: { ...EMPTY, write_up: 'Welcome.' } };
const wrong: Service = { ...EMPTY, address: 'photos.example', apps: [{ name: 'Photos for phones', devices: [], link: 'https://apps.example/phone', recommended: true }] };
const marked = (...fields: string[]): Shown['wrong'] => Object.fromEntries(fields.map((field) => [field, ruleOf(field)]));
const theirs: Service = { ...dressed, name: 'Family photos', description: 'All our photos, **backed up** on `shelf`', groups: [], write_up: 'Photos has moved.\n\n## Set up your phone again\n1. Open the app.', apps: pictured.apps.slice(0, 2) };
const [alone] = rows.filter(({ groups }) => groups.length === 0) as [Row];
const nobody = at({ at: 'service', id: alone.id }, { ...EMPTY, name: alone.name, address: alone.address, description: alone.description, heading: alone.heading });
const many: Many = { is: 'asking', how: 'add', groups: ['guests'], waits: 0, all: rows.slice(0, 4).map(({ id, name }) => ({ id, name, is: 'waits', says: '' })) };
const [first, second, third, fourth] = many.all as [Many['all'][0], Many['all'][0], Many['all'][0], Many['all'][0]];
const picked: Shown = { ...list, chosen: many.all.map(({ id }) => id) };

export const fixtures = {
    loading: NONE,
    ready: list,
    empty: { ...list, rows: [], sections: [], unseen: [] },
    unread: { ...NONE, me, is: 'unread' },
    'signed-out': { ...NONE, is: 'signed-out' },
    forbidden: { ...NONE, me: { ...me, admin: false }, is: 'forbidden' },
    unproven: { ...NONE, me, is: 'unproven' },
    partly: { ...list, partly: true },
    open: one,
    reading: { ...one, held: 'reading' },
    'one-unread': { ...one, held: 'unread' },
    nobody,
    hidden: { ...nobody, unseen: [], ...said(hidden(alone.name)) },
    typed,
    prove: { ...typed, working: true, proof: UNCONFIRMED['check'] ?? '' },
    check: { ...added, draft: wrong, cards: [0], logo: null, adding: 'Brass Band', titling: true, wrong: { ...marked('name', 'address', 'heading', 'app-0-devices'), 'new-group': GROUP_RULE }, ...said(TOLD.check, 'wrong') },
    working: { ...typed, working: true, ...said(TOLD.working, 'working') },
    remove: { ...one, asks: { act: 'remove' } },
    leave: { ...chosen, asks: { act: 'leave' } },
    losing: { ...list, asks: { act: 'losing', headings: ['Library'] } },
    rename: { ...list, asks: { act: 'rename', heading: 'Library' } },
    'rename-again': { ...list, asks: { act: 'rename', heading: 'Library', typed: 'Reading', wrong: TOLD.busy } },
    make: { ...list, asks: { act: 'make', ids: [id] } },
    'make-again': { ...list, asks: { act: 'make', ids: [id], typed: 'Pictures', wrong: TOLD.busy } },
    saved: { ...one, ...said(savedAs('saved', dressed, list)) },
    written: { ...about, ...said('The text of Household is saved.') },
    added: { ...one, ...said(savedAs('added', { ...dressed, groups: ['network-keepers'] }, list)) },
    unpictured: { ...chosen, ...said(WORDS.unpictured, 'wrong') },
    'lost-picture': { ...typed, draft: { ...draft, banner: 'x'.repeat(22), apps: pictured.apps.map((one, n) => (n === 1 ? { ...one, logo: 'y'.repeat(22) } : one)) }, wrong: marked('banner', 'app-1-logo'), ...said(WORDS.lost, 'wrong') },
    crowded: { ...typed, ...said(crowded(2), 'wrong') },
    page: welcome,
    wordy: { ...shorter, ...said(WORDS.wordy, 'wrong') },
    moved: { ...list, ...said(movedTo('Books', 'Library', 1, 3)) },
    unmoved: { ...list, ...said(WORDS.unmoved, 'wrong') },
    removed: { ...list, ...said(removed('Router')) },
    orphaned: { ...added, ...said(WORDS.orphaned, 'wrong') },
    adrift: { ...about, draft: { ...EMPTY, write_up: 'Ask Ada.' }, rows: rows.slice(0, 3), ...said(WORDS.adrift, 'wrong') },
    undecided: { ...typed, theirs, met: 1 },
    over: { ...typed, from: theirs, over: { theirs, took: differences(typed, theirs).filter(({ by }) => by === 'theirs') } },
    stale: { ...one, ...said(TOLD.stale, 'wrong', true) },
    full: { ...added, ...said(WORDS.full, 'wrong') },
    limited: { ...list, ...said(limited('60'), 'wrong') },
    chosen: picked,
    groups: { ...picked, many },
    going: { ...picked, working: true, many: { ...many, is: 'going', all: [{ ...first, is: 'done' }, { ...second, is: 'now' }, third, fourth] } },
    done: { ...picked, many: { ...many, is: 'over', all: [{ ...first, is: 'left', says: WORDS.gone }, { ...second, is: 'done' }, { ...third, is: 'failed', says: TOLD.failed }, { ...fourth, is: 'not', says: 'Not done.' }] } },
} satisfies Record<string, Shown>;
