import { EMPTY, headingsOf } from '../script/form.ts';
import type { Row, Service, Shown, State } from '../script/form.ts';
import { logoAt, pictureAt, UNWRITTEN } from '../script/tiles.ts';
import type { App } from '../script/tiles.ts';
import { me } from './admin.ts';
import { guide, pictured, texts, tiles } from './home.ts';

const seen = [[], ['household'], ['household', 'guests'], [], ['household'], [], ['network-keepers']];
export const rows: Row[] = tiles.map((tile, i) => ({ ...tile, groups: seen[i] ?? [] }));

const { id, guide: _, logo: __, pictures: ___, ...rest } = guide;
export const service: Service = { ...rest, groups: ['household'] };
const [app, ...apps] = pictured.apps as [App, ...App[]];
const dressed: Service = { ...service, banner: pictured.banner ?? '', apps: [app, ...apps.map(({ logo: _, ...one }) => one)] };
const draft: Service = { ...dressed, description: 'The photos of the whole family' };

const list: Shown = { me, listed: true, rows, texts, sections: headingsOf(rows), place: { at: 'list', id: '' }, held: 'done', draft: EMPTY, typed: false, loose: false, logo: null, pictures: {}, theirs: null, sure: false, leaving: false, losing: [], last: null, proving: false, members: { household: 4, guests: 1, school: 2 }, counted: true, fields: {} };
const none: Shown = { ...list, me: null, listed: false, rows: [], texts: UNWRITTEN, sections: [] };
const one: Shown = { ...list, place: { at: 'service', id }, draft: dressed, pictures: Object.fromEntries(pictured.pictures.map((one) => [one.id, { ...one, at: pictureAt(id, one) }])), fields: { name: service.name } };
const chosen: Shown = { ...one, logo: { png: '', url: `${logoAt(guide)}&chosen` } };
const typed: Shown = { ...one, draft, typed: true };
const added: Shown = { ...list, place: { at: 'new', id: '' }, draft, typed: true, logo: chosen.logo };
const proving: Shown = { ...typed, proving: true };
const about: Shown = { ...list, place: { at: 'section', id: 'Household' }, draft: { ...EMPTY, write_up: texts.sections[1]?.write_up ?? '' } };
const welcome: Shown = { ...list, place: { at: 'page', id: '' }, draft: { ...EMPTY, write_up: texts.write_up }, typed: true };
const wrong: Service = { ...EMPTY, address: 'photos.example', apps: [{ name: 'Photos for phones', devices: [], link: 'https://apps.example/phone', recommended: true }] };

export const fixtures = {
    loading: none,
    reading: { ...one, held: 'reading' },
    ready: list,
    unread: { ...one, held: 'unread' },
    'signed-out': none,
    over: typed,
    forbidden: none,
    prove: proving,
    waiting: proving,
    checking: proving,
    cancelled: proving,
    rejected: proving,
    unmatched: proving,
    unproven: typed,
    check: { ...added, draft: wrong, fields: { at: 'name address app-0-devices' } },
    working: typed,
    sure: { ...one, sure: true, last: 'Library' },
    leave: { ...chosen, leaving: true },
    losing: { ...list, losing: ['Library'] },
    saved: one,
    landed: typed,
    written: { ...about, fields: { of: 'section', heading: 'Household' } },
    added: { ...one, fields: { ...one.fields, sees: 'no' } },
    unchanged: one,
    unpictured: chosen,
    'lost-picture': { ...typed, draft: { ...draft, banner: 'x'.repeat(22), apps: pictured.apps }, fields: { at: 'banner app-1-logo' } },
    crowded: { ...typed, fields: { more: '2' } },
    wordy: welcome,
    moved: { ...list, fields: { of: 'service', name: 'Books', section: 'Library', place: '1', count: '3' } },
    unmoved: list,
    removed: { ...list, rows: [], fields: { name: 'Router' } },
    gone: list,
    orphaned: { ...added, rows: rows.slice(1) },
    adrift: { ...about, typed: true, rows: rows.slice(0, 3) },
    changed: { ...typed, theirs: { ...service, name: 'Family photos', groups: [], write_up: 'Photos has moved.\n\n## Set up your phone again\n1. Open the app.', apps: pictured.apps.slice(0, 2) } },
    'changed-unread': typed,
    stale: one,
    full: added,
    malformed: typed,
    busy: typed,
    limited: { ...list, fields: { seconds: '60' } },
    unsure: typed,
    'unsure-new': added,
    unreachable: typed,
    failed: { ...added, draft: EMPTY, typed: false },
} satisfies Record<State, Shown>;
