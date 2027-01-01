import { moved } from './access.ts';
import { BEGUN } from './administering.ts';
import type { Common } from './administering.ts';
import type { Difference, Field, Value } from './differs.ts';
import { differing } from './differs.ts';
import { begunWith } from './drafting.ts';
import type { Drafted } from './drafting.ts';
import { EMPTY, LIST, namedIn, same, textAt } from './form.ts';
import type { Home, Place, Row, Service } from './form.ts';
import { GROUP_RULE } from './group.ts';
import type { World } from './group.ts';
import type { Drawn } from './logo.ts';
import type { Made } from './picture.ts';
import type { Picture } from './prose.ts';
import { MANY, movedBy, movedWords } from './regroup.ts';
import type { Chosen, Many } from './regroup.ts';
import { pictureAt, sectionsOf, UNWRITTEN } from './tiles.ts';
import type { App, Device, Picture as Held } from './tiles.ts';
import { counted } from './told.ts';

export type Asks = { act: 'leave' | 'remove' } | { act: 'losing'; headings: readonly string[] } | Naming;
/** With what was typed and what was wrong, if it was sent and not done. */
export type Naming = ({ act: 'rename'; heading: string } | { act: 'make'; ids: readonly string[] }) & { typed?: string; wrong?: string };

export type Shown = Common & Chosen & Drafted<Service> & Home & Pick<World, 'groups' | 'people' | 'partly'> & {
    /** The sections the host has, while `rows` may show a move that is not done yet. */
    sections: readonly string[];
    place: Place;
    held: 'reading' | 'unread' | 'done';
    /** Whether the name of a new section is typed, in the place of one that is picked. */
    titling: boolean;
    /** One number for each app of the draft, so that a logo that is still drawn finds its own. */
    cards: readonly number[];
    /** No text where the one that it has is to go, and null where it stays. */
    logo: Drawn | '' | null;
    /** The pictures of the service that the host has, and those drawn here. */
    kept: readonly Held[];
    fresh: Readonly<Record<string, Made>>;
    /** The services in no group of which nobody has said that it shall be so, as far as it is known. */
    unseen: readonly string[] | null;
    asks: Asks | null;
};
export const NONE: Shown = {
    ...BEGUN, ...begunWith(EMPTY), rows: [], texts: UNWRITTEN, sections: [], groups: [], people: [], partly: false, place: LIST, held: 'done',
    titling: false, cards: [], logo: null, kept: [], fresh: {}, unseen: null, asks: null, chosen: [], many: null,
};

export const WORDS = {
    unchanged: 'There is nothing to save.',
    gone: 'It was removed.',
    missing: 'This is not there any more.',
    orphaned: 'Somebody removed this service meanwhile. What you typed is still here: add it as a new one, or close it.',
    adrift: 'This section is not there any more, so its text is not saved. Copy it before you close this.',
    unpictured: 'It is saved, but not every picture. Save again.',
    lost: 'A picture is missing. Add it again, or take it out.',
    wordy: 'The texts of the home page and its sections are too long together, so nothing is changed. Shorten one.',
    landed: 'An earlier save has arrived. What the form says now is not saved.',
    undone: 'The services were changed meanwhile, so this is not done.',
    unmoved: 'The services were changed meanwhile, so this move is not done.',
    full: 'There can be no more than 64 services.',
    large: 'This is too much for one service, and nothing is changed. Shorten the text of the guide.',
    malformed: 'This was not accepted, and nothing is changed. Look at the addresses first.',
    unsureNew: 'There was no clear answer. If the service is not in the list, add it again.',
    file: 'That file is no picture this browser can read.',
    nobody: 'Nobody sees it. Pick at least one group.',
    nobodyNow: 'Nobody sees it now.',
    open: 'Others can still open its address.',
    still: 'To move services, clear the search and the sorting.',
    free: '1 to 64 characters, and not in use.',
    empty: 'There are no services yet. A service is a tile on the home page that leads to something you run, such as a photo library or a wiki.',
} as const;
export const removed = (name: string): string => `${name} is removed.`;
export const hidden = (name: string): string => `Nobody shall see ${name}. The home page does not remind you of it any more.`;
export const crowded = (more: number): string => `This is too much: a service has room for 12 pictures, with its banner and the logos of its apps. Take out ${more}.`;
/** Whether who saves it sees it too. */
export const savedAs = (how: 'saved' | 'added', { name, groups }: Service, { me, people }: Pick<Shown, 'me' | 'people'>): string => {
    const own = people.find(({ id }) => id === me?.id);
    const sees = groups.length === 0 ? ' Nobody sees it, since it is in no group.' : own === undefined || groups.some((one) => own.groups.includes(one)) ? '' : ' You do not see it: you are in none of its groups.';
    return `${name} is ${how}.${sees}`;
};
export const NO_SECTION = 'No section';
const UNDER_NONE = 'the services without a section';
export const textOf = ({ at, id }: Place): string => (at === 'page' ? 'the home page' : id || UNDER_NONE);
export const headingsIn = (headings: readonly string[]): string => headings.map((one) => one || UNDER_NONE).join(', ');
export const movedTo = (what: string, heading: string | null, at: number, count: number): string => `${what}: ${heading === null ? '' : `${heading || NO_SECTION}, `}${at} of ${count}.`;

const ADDRESS = 'A whole address with https://, such as https://photos.example.';
/** What each field takes. It stands below the field, and in the place of what is wrong. */
export const RULES: Readonly<Record<string, string>> = {
    name: '1 to 64 characters.',
    address: ADDRESS,
    description: 'At most 300 characters.',
    heading: '1 to 64 characters.',
    group: MANY.groups,
    'new-group': GROUP_RULE,
    'write-up': 'This is too long.',
    banner: 'The banner is missing. Choose it again, or remove it.',
};
const OF_APP: Readonly<Record<string, string>> = { name: '1 to 64 characters.', link: ADDRESS, devices: 'Pick a device.', logo: 'The logo is missing. Choose it again, or remove it.' };
export const ruleOf = (field: string): string => RULES[field] ?? OF_APP[field.split('-').at(-1) ?? ''] ?? '';
/** Whether one of the fields is in the part of the form that is folded. */
export const isFolded = (wrong: Shown['wrong']): boolean => Object.keys(wrong).some((field) => ['write-up', 'banner'].includes(field) || field.startsWith('app-'));

export const DEVICE_NAMES: Readonly<Record<Device, string>> = { iphone: 'iPhone and iPad', android: 'Android', mac: 'Mac', windows: 'Windows', linux: 'Linux' };
const linesIn = (write_up: string): Value[] => write_up.split('\n').map((line) => {
    const [, text, picture] = /^!\[(.*)\]\(picture:([\w-]{22})\)\s*$/.exec(line) ?? [];
    return text === undefined || picture === undefined ? line : { text, picture };
});
const appIn = ({ name, devices, link, recommended, logo }: App): Value => {
    const text = `${name.trim()}, for ${devices.map((one) => DEVICE_NAMES[one]).join(', ')}${recommended ? ', recommended' : ''}: ${link.trim()}`;
    return logo === undefined ? text : { text, picture: logo };
};
const TEXT: Field<Service, Value> = { name: 'Text', keys: ['write_up'], of: ({ write_up }) => linesIn(write_up) };
const FIELDS: readonly Field<Service, Value>[] = [
    { name: 'Name', keys: ['name'], of: ({ name }) => name.trim() },
    { name: 'Section', keys: ['heading'], of: ({ heading }) => heading.trim() || NO_SECTION },
    { name: 'Address', keys: ['address'], of: ({ address }) => address.trim() },
    { name: 'Description', keys: ['description'], of: ({ description }) => description.trim() },
    { name: 'Who sees it', keys: ['groups'], of: ({ groups }) => (groups.length === 0 ? 'Nobody' : [...groups].sort()) },
    { name: 'Banner', keys: ['banner'], of: ({ banner }) => (banner === undefined ? 'None' : { text: 'A banner', picture: banner }) },
    { ...TEXT, name: 'Text of the guide' },
    { name: 'Apps', keys: ['apps'], of: ({ apps }) => apps.map(appIn) },
];
/** A text of the home page or of a section is edited as the text of a service is. */
export const writes = ({ at }: Place): boolean => at === 'page' || at === 'section';
export const fieldsOf = (place: Place): readonly Field<Service, Value>[] => (writes(place) ? [TEXT] : FIELDS);
export const differences = ({ place, from, draft }: Shown, theirs: Service): Difference[] => differing(fieldsOf(place), from, draft, theirs);

export const rowOf = ({ rows, place }: Pick<Shown, 'rows' | 'place'>): Row | undefined => (place.at === 'service' ? rows.find(({ id }) => id === place.id) : undefined);
export const titleOf = (shown: Pick<Shown, 'rows' | 'place' | 'from'>): string => {
    const { place, from } = shown;
    if (place.at === 'new') return 'New service';
    return writes(place) ? `Text of ${textOf(place)}` : (rowOf(shown)?.name ?? from.name);
};
/** The pictures that the draft names and the host does not have yet. */
export const unsentOf = ({ kept, fresh }: Pick<Shown, 'kept' | 'fresh'>, of: Service): Made[] => namedIn(of).flatMap((id) => (kept.some((one) => one.id === id) ? [] : (fresh[id] ?? [])));
export const picturesIn = ({ place, kept, fresh }: Pick<Shown, 'place' | 'kept' | 'fresh'>): Record<string, Picture> => ({ ...Object.fromEntries(kept.map((one) => [one.id, { ...one, at: pictureAt(place.id, one) }])), ...fresh });
export const isUnnamed = ({ titling, draft }: Pick<Shown, 'titling' | 'draft'>): boolean => titling && draft.heading.trim() === '';
export const isTyped = (shown: Shown): boolean => shown.place.at !== 'list' && shown.held === 'done' && (shown.adding.trim() !== '' || isUnnamed(shown) || !same(shown.draft, shown.from) || unsentOf(shown, shown.draft).length > 0);
export const isUnsaved = (shown: Shown): boolean => isTyped(shown) || shown.logo !== null;
/** The section whose text goes with this service, since it is the last one there, or null. */
export const goingWith = ({ rows, texts, place }: Home & { place: Place }): string | null => {
    const [heading, own] = sectionsOf(rows).find(([, own]) => own.some(({ id }) => place.at === 'service' && id === place.id)) ?? ['', []];
    return own.length === 1 && textAt({ rows, texts }, { at: 'section', id: heading }) !== '' ? heading : null;
};
/** Those of it that nobody sees, although nobody has said that it shall be so. */
export const unseenOf = ({ rows, unseen }: Pick<Shown, 'rows' | 'unseen'>): Row[] => rows.filter(({ id, groups }) => groups.length === 0 && unseen?.includes(id));

/** What follows for people once it is saved. */
export const follow = ({ people, partly, place, from, draft }: Shown): string => {
    if (partly || writes(place)) return '';
    const { lost, won } = moved(people, from.groups, draft.groups);
    return [...(lost.length > 0 ? [`${counted(lost.length, 'person does', 'people do')} not see it any more.`] : []), ...(won.length > 0 ? [`${counted(won.length, 'more person sees', 'more people see')} it.`] : [])].join(' ');
};
export const seenBy = ({ groups }: Row): string => `Seen by ${groups.join(', ') || 'nobody'}`;
export const manyFollow = ({ rows, people, partly }: Shown, many: Many): string =>
    (partly || many.groups.length === 0 ? '' : movedWords(movedBy(people, rows.filter(({ id }) => many.all.some((one) => one.id === id)).map(({ groups }) => groups), many), 'see'));
