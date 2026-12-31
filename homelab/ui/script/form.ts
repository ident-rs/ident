import { member } from './api.ts';
import type { Refusal } from './api.ts';
import type { Drawn } from './logo.ts';
import type { Picture } from './prose.ts';
import { count, id, list, text } from './own.ts';
import { isGroup } from './people.ts';
import type { Me } from './people.ts';
import { address, appOf, bannerIn, DEVICES, picturesOf, sectionsOf, textsOf, tileOf } from './tiles.ts';
import type { App, Picture as Held, Texts, Tile } from './tiles.ts';

/** In no group, everybody sees it. */
export type Service = { name: string; address: string; description: string; heading: string; groups: string[]; write_up: string; apps: App[]; banner?: string };
export type Row = Tile & { groups: string[] };

export type Home = { rows: readonly Row[]; texts: Texts };

export type Place = { at: 'list' | 'new' | 'service' | 'page' | 'section'; id: string };

export type Arrangement =
    | { does: 'put'; ids: readonly string[]; heading: string; at: number }
    | { does: 'shift'; heading: string; at: number }
    | { does: 'rename'; heading: string; to: string };

export type State =
    | 'loading'
    | 'reading'
    | 'ready'
    | 'unread'
    | 'signed-out'
    | 'over'
    | 'forbidden'
    | 'prove'
    | 'waiting'
    | 'checking'
    | 'cancelled'
    | 'rejected'
    | 'unmatched'
    | 'unproven'
    | 'check'
    | 'working'
    | 'sure'
    | 'leave'
    | 'losing'
    | 'saved'
    | 'landed'
    | 'written'
    | 'added'
    | 'unchanged'
    | 'unpictured'
    | 'lost-picture'
    | 'crowded'
    | 'wordy'
    | 'moved'
    | 'unmoved'
    | 'removed'
    | 'gone'
    | 'orphaned'
    | 'adrift'
    | 'changed'
    | 'changed-unread'
    | 'stale'
    | 'full'
    | 'malformed'
    | 'busy'
    | 'limited'
    | 'unsure'
    | 'unsure-new'
    | 'unreachable'
    | 'failed';

export type Fields = Readonly<Record<string, string>>;

/** `theirs` is what somebody else has made of the service in sight, while what is typed differs. `logo` is no text when the one it has is to go. */
export type Shown = {
    me: Me | null;
    listed: boolean;
    rows: readonly Row[];
    texts: Texts;
    /** The sections the host has, while `rows` may show a move that is not done yet. */
    sections: readonly string[];
    place: Place;
    held: 'reading' | 'unread' | 'done';
    draft: Service;
    typed: boolean;
    loose: boolean;
    logo: Drawn | '' | null;
    pictures: Readonly<Record<string, Picture>>;
    theirs: Service | null;
    sure: boolean;
    leaving: boolean;
    losing: readonly string[];
    last: string | null;
    proving: boolean;
    members: Readonly<Record<string, number>>;
    counted: boolean;
    fields: Fields;
};

export const viewOf = (state: State, { listed, proving }: Pick<Shown, 'listed' | 'proving'>): 'none' | 'again' | 'proof' | 'services' => {
    if (state === 'signed-out' || state === 'forbidden') return 'none';
    if (proving) return 'proof';
    if (listed) return 'services';
    return state === 'loading' || state === 'reading' ? 'none' : 'again';
};

export const GOING: readonly State[] = ['loading', 'working', 'waiting', 'checking'];
export const CALM: readonly State[] = [...GOING, 'reading', 'saved', 'written', 'added', 'unchanged', 'moved', 'removed'];
export const KEPT: Partial<Record<Refusal['reason'], State>> = { 'step-up': 'unproven', full: 'full', malformed: 'malformed', busy: 'busy', limited: 'limited' };

export const LIST: Place = { at: 'list', id: '' };
export const NEW: Place = { at: 'new', id: '' };
export const PAGE: Place = { at: 'page', id: '' };
export const EMPTY: Service = { name: '', address: '', description: '', heading: '', groups: [], write_up: '', apps: [] };

const decoded = (part: string): string | null => {
    try {
        return decodeURIComponent(part);
    } catch {
        return null;
    }
};
/** Null for a fragment that names none, as the link that skips to the content has. */
export const placeOf = (of: string): Place | null => {
    const { hash } = new URL(of);
    if (hash === '' || hash === '#services') return LIST;
    if (hash === '#new') return NEW;
    if (hash === '#page') return PAGE;
    const heading = hash.startsWith('#section=') ? decoded(hash.slice(9)) : null;
    if (heading !== null) return { at: 'section', id: heading };
    const named = /^#service=([A-Za-z0-9_-]{22})$/.exec(hash)?.[1];
    return named === undefined ? null : { at: 'service', id: named };
};
export const hashOf = ({ at, id: of }: Place): string => (at === 'service' ? `#service=${of}` : at === 'section' ? `#section=${encodeURIComponent(of)}` : at === 'list' ? '#services' : `#${at}`);

export const tidy = ({ name, address: at, description, heading, groups, write_up, apps, banner }: Service): Service => ({
    name: name.trim(),
    address: at.trim(),
    description: description.trim(),
    heading: heading.trim(),
    groups: [...groups].sort(),
    write_up,
    apps: apps.map((app) => ({ name: app.name.trim(), devices: DEVICES.filter((one) => app.devices.includes(one)), link: app.link.trim(), recommended: app.recommended, ...(app.logo !== undefined && { logo: app.logo }) })),
    ...(banner !== undefined && { banner }),
});
export const completed = (typed: string): string => (typed.trim() === '' || /^\s*(?:https?:|[a-z][\w+.-]*:\/\/)/i.test(typed) ? typed : `https://${typed.trim()}`);
export const same = (one: Service, other: Service): boolean => JSON.stringify(tidy(one)) === JSON.stringify(tidy(other));

export const MOST_APPS = 8;
export const MOST_PICTURES = 12;
export const mostOf = ({ at }: Place): number => (at === 'section' ? 2000 : 8000);
const inText = (write_up: string): string[] => [...write_up.matchAll(/\(picture:([\w-]{22})\)/g)].map(([, id = '']) => id);
export const namedIn = ({ write_up, apps, banner }: Pick<Service, 'write_up' | 'apps' | 'banner'>): string[] => [...new Set([...inText(write_up), ...apps.flatMap(({ logo }) => logo ?? []), ...(banner === undefined ? [] : [banner])])];
export const missingIn = ({ write_up, apps, banner }: Service, isThere: (id: string) => boolean): string[] => [
    ...(banner === undefined || isThere(banner) ? [] : ['banner']),
    ...(inText(write_up).every(isThere) ? [] : ['write-up']),
    ...apps.flatMap(({ logo }, i) => (logo === undefined || isThere(logo) ? [] : [`app-${i}-logo`])),
];
// a row of the host: its format byte, the logo's 16 bytes, 2 bytes and 22 for each picture, and the service as JSON
const MOST_BYTES = 32_768 - 17 - 2 - 22 * MOST_PICTURES;
const bytesOf = (json: unknown): number => new TextEncoder().encode(JSON.stringify(json)).length;
const isLine = (typed: string, most: number): boolean => [...typed].length <= most && !/\p{Cc}/u.test(typed);
const isTitle = (typed: string): boolean => typed !== '' && isLine(typed, 64);
export const isText = (typed: string, most: number): boolean => [...typed].length <= most && !/[^\P{Cc}\n\t]/u.test(typed);
export const isAddress = (typed: string): boolean => typed.length <= 1024 && /^https:\/\/[^/?#@]+(?:[/?#]|$)/.test(typed) && /^[\w.~:/?#[\]@!$&'()*+,;=%-]+$/.test(typed) && URL.canParse(typed);

export const faults = (service: Service): string[] => {
    const { name, address: at, description, heading, groups, write_up, apps } = service;
    const checks: [string, boolean][] = [
        ['name', isTitle(name)],
        ['address', isAddress(at)],
        ['description', isLine(description, 300)],
        ['heading', isLine(heading, 64)],
        ['group', groups.length <= 32 && groups.every(isGroup)],
        ['write-up', isText(write_up, 8000) && bytesOf(service) <= MOST_BYTES],
        ...apps.flatMap((app, i): [string, boolean][] => [
            [`app-${i}-name`, isTitle(app.name)],
            [`app-${i}-link`, isAddress(app.link)],
            [`app-${i}-devices`, app.devices.length > 0],
        ]),
    ];
    return checks.filter(([, right]) => !right).map(([field]) => field);
};

export const partOf = (service: Service, field: string): unknown => {
    const [, i, part] = /^app-(\d)-(name|link|devices|logo)$/.exec(field) ?? [];
    if (i !== undefined) return service.apps[Number(i)]?.[part as 'name' | 'link' | 'devices' | 'logo'];
    return field === 'group' ? service.groups : service[field.replace('-', '_') as keyof Service];
};

export const headingsOf = (rows: readonly Row[]): string[] => sectionsOf(rows).map(([heading]) => heading).filter(Boolean);
export const isFree = (typed: string, rows: readonly Row[]): boolean => isTitle(typed) && !headingsOf(rows).includes(typed);
export const arranged = (rows: readonly Row[], change: Arrangement): Row[] => {
    let sections = sectionsOf(rows);
    if (change.does === 'rename') sections = sections.map(([heading, own]) => [heading === change.heading ? change.to : heading, own]);
    else if (change.does === 'shift') {
        const moved = sections.filter(([heading]) => heading === change.heading);
        sections = sections.filter(([heading]) => heading !== change.heading).toSpliced(change.at, 0, ...moved);
    } else {
        const moved = sections.flatMap(([, own]) => own).filter(({ id }) => change.ids.includes(id));
        if (!sections.some(([heading]) => heading === change.heading)) sections.push([change.heading, []]);
        sections = sections.map(([heading, own]) => {
            const rest = own.filter((one) => !moved.includes(one));
            return [heading, heading === change.heading ? rest.toSpliced(change.at, 0, ...moved) : rest];
        });
    }
    return sections.flatMap(([heading, own]) => own.map((row) => ({ ...row, heading })));
};
export const orderOf = (rows: readonly Row[]): { heading: string; services: string[] }[] => sectionsOf(rows).map(([heading, own]) => ({ heading, services: own.map(({ id }) => id) }));
const textIn = (texts: Texts, heading: string): string => texts.sections.find((one) => one.heading === heading)?.write_up ?? '';
export const textAt = ({ rows, texts }: Home, { at, id: heading }: Place): string | null => (at === 'page' ? texts.write_up : sectionsOf(rows).some(([one]) => one === heading) ? textIn(texts, heading) : null);
export const withText = ({ rows, texts }: Home, { at, id: heading }: Place, write_up: string): Home => ({
    rows,
    texts: at === 'page' ? { ...texts, write_up } : { ...texts, sections: [...texts.sections.filter((one) => one.heading !== heading), ...(write_up === '' ? [] : [{ heading, write_up }])] },
});
/** A text whose section is gone stays in `texts` until `housed`. */
export const changed = ({ rows, texts }: Home, change: Arrangement): Home => {
    const named = change.does !== 'rename' ? texts.sections : texts.sections.map((one) => (one.heading === change.heading ? { ...one, heading: change.to } : one));
    const sections = [...Map.groupBy(named, ({ heading }) => heading)].map(([heading, all]) => ({ heading, write_up: all.map(({ write_up }) => write_up).join('\n\n') }));
    return { rows: arranged(rows, change), texts: { ...texts, sections } };
};
export const lostIn = ({ rows, texts }: Home): string[] => texts.sections.map(({ heading }) => heading).filter((heading) => !rows.some((row) => row.heading === heading));
export const housed = (home: Home): Home => {
    const lost = lostIn(home);
    return { rows: home.rows, texts: { ...home.texts, sections: home.texts.sections.filter(({ heading }) => !lost.includes(heading)) } };
};
/** The host refuses a body that is silent on a text. */
export const bodyOf = ({ rows, texts }: Home): { write_up: string; sections: { heading: string; services: string[]; write_up: string }[] } => ({ write_up: texts.write_up, sections: orderOf(rows).map((one) => ({ ...one, write_up: textIn(texts, one.heading) })) });
export const hasRoom = ({ write_up, sections }: Texts): boolean => bytesOf({ ...(write_up !== '' && { write_up }), ...(sections.length > 0 && { sections }) }) <= 31_742;
export const groupsOf = (rows: readonly Row[]): string[] => [...new Set(rows.flatMap(({ groups }) => groups))].sort();

const groupIn = (one: unknown): string => {
    if (typeof one !== 'string') throw new TypeError('groups');
    return one;
};
const versionOf = (json: unknown): number | null => (member(json, 'version') === undefined ? null : count(json, 'version'));
const orNull = <T>(read: () => T): T | null => {
    try {
        return read();
    } catch {
        return null;
    }
};

export const listOf = (json: unknown): { version: number | null; rows: Row[]; texts: Texts } | null =>
    orNull(() => ({ version: versionOf(json), rows: list(json, 'services', (one) => ({ ...tileOf(one), groups: list(one, 'groups', groupIn) })), texts: textsOf(json) }));

export const wholeOf = (json: unknown): { version: number | null; service: Service; pictures: Held[] } | null =>
    orNull(() => {
        const one = member(json, 'service');
        const service = tidy({ name: text(one, 'name'), address: address(one, 'address'), description: text(one, 'description'), heading: text(one, 'heading'), groups: list(one, 'groups', groupIn), write_up: text(one, 'write_up'), apps: list(one, 'apps', appOf), ...bannerIn(one) });
        return { version: versionOf(json), service, pictures: picturesOf(json) };
    });

export const madeOf = (json: unknown): string | null => orNull(() => id(json));
