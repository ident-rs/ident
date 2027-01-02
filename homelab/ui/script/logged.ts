import { BEGUN } from './administering.ts';
import type { Common } from './administering.ts';
import { hashOf as applicationAt } from './entry.ts';
import { hashOf as serviceAt } from './form.ts';
import { definedOf } from './group.ts';
import type { World } from './group.ts';
import { hashOf as groupAt } from './grouped.ts';
import { ALL, isWhole } from './log.ts';
import type { Change, Entry, Filter, Line, To } from './log.ts';
import { lastDay } from './peopled.ts';
import { beginOf, hashOf as personAt } from './people.ts';
import { counted } from './told.ts';
import { time } from './when.ts';

/** Something that the log can be narrowed to, by its name. */
export type Thing = { id: string; name: string };
export type Shown = Common & World & {
    filter: Filter;
    /** What the fields of the days hold. One that is half typed narrows nothing yet. */
    days: Pick<Filter, 'from' | 'until'>;
    lines: readonly Line[] | 'reading' | 'unread';
    /** Where the lines before these begin, or null if these are all. */
    older: number | null;
    /** The number of the entry that is open, and that entry. */
    open: number | null;
    one: Line | 'reading' | 'unread' | null;
    /** The applications and the services, once they are asked for. */
    things: Readonly<Record<string, readonly Thing[]>>;
};
export const NONE: Shown = { ...BEGUN, groups: [], version: '', following: false, people: [], partly: false, filter: ALL, days: ALL, lines: 'reading', older: null, open: null, one: null, things: {} };

/** An address that says something the host does not take narrows nothing by it. */
export const filterIn = (address: string): { open: number | null; filter: Filter } => {
    const [place = '', ...rest] = new URL(address).hash.split('&');
    const said = new URLSearchParams(rest.join('&'));
    const [id, word] = [/^[\w-]{1,64}$/, /^[a-z-]{1,32}$/];
    const of = (name: keyof Filter, form: RegExp): string => (form.test(said.get(name) ?? '') ? (said.get(name) ?? '') : '');
    const day = (name: keyof Filter): string => (isWhole(said.get(name) ?? '') ? (said.get(name) ?? '') : '');
    const [kind, act] = [of('kind', word), of('act', word)];
    const number = /^#entry=(\d{1,15})$/.exec(place)?.[1];
    return {
        open: number === undefined ? null : Number(number),
        filter: { person: of('person', id), kind: Object.hasOwn(KINDS, kind) ? kind : '', thing: of('thing', id), act: Object.hasOwn(ACTS, act) ? act : '', from: day('from'), until: day('until') },
    };
};

const KINDS: Readonly<Record<string, { name: string; one: string; of: string }>> = {
    person: { name: 'People', one: 'somebody', of: '{}' },
    group: { name: 'Groups', one: 'a group', of: 'the group {}' },
    application: { name: 'Applications', one: 'an application', of: 'the application {}' },
    service: { name: 'Services', one: 'a service', of: 'the service {}' },
    services: { name: 'Home page', one: 'the home page', of: 'the home page' },
    message: { name: 'Messages', one: 'a message', of: 'a message' },
    deployment: { name: 'The whole service', one: 'this service', of: 'this service' },
    keys: { name: 'Signing keys', one: 'the signing keys', of: 'the signing keys' },
};
/** What each act sets out to do, and to what kind. */
const ACTS: Readonly<Record<string, readonly [kind: string, text: string]>> = {
    invited: ['person', 'Invite {}'],
    'link-made': ['person', 'Make a link for {}'],
    'link-mailed': ['person', 'Mail a link to {}'],
    'groups-changed': ['person', 'Change the groups of {}'],
    'name-changed': ['person', 'Change the name of {}'],
    'email-changed': ['person', 'Change the email address of {}'],
    'email-vouched': ['person', 'Confirm the email address of {}'],
    'end-changed': ['person', 'Change the last day of {}'],
    'role-changed': ['person', 'Change the role of {}'],
    disabled: ['person', 'Turn off sign-in for {}'],
    enabled: ['person', 'Turn on sign-in for {}'],
    opened: ['person', 'Open the account of {}'],
    'session-ended': ['person', 'Sign out {} in one place'],
    'sessions-ended': ['person', 'Sign out {} everywhere'],
    deleted: ['person', 'Delete {}'],
    recovered: ['person', 'Recover the account of {}'],
    'set-up': ['person', 'Set up this service with {}'],
    'group-made': ['group', 'Make {}'],
    'group-renamed': ['group', 'Rename {}'],
    'group-removed': ['group', 'Remove {}'],
    'application-added': ['application', 'Add {}'],
    'application-changed': ['application', 'Change {}'],
    'application-removed': ['application', 'Remove {}'],
    'secret-renewed': ['application', 'Make a new secret for {}'],
    'service-added': ['service', 'Add {}'],
    'service-changed': ['service', 'Change {}'],
    'service-removed': ['service', 'Remove {}'],
    'service-hidden': ['service', 'Show {} to nobody'],
    'logo-changed': ['service', 'Change the logo of {}'],
    'picture-added': ['service', 'Add a picture to {}'],
    'services-ordered': ['services', 'Change {}'],
    'message-sent': ['message', 'Send {}'],
    'message-removed': ['message', 'Remove {}'],
    restored: ['deployment', 'Restore a backup of {}'],
    exported: ['deployment', 'Save a list as a file'],
    'key-replaced': ['keys', 'Replace {}'],
};
/** What applications and services call what was changed in them, and people. */
const SETTINGS: Readonly<Record<string, string>> = {
    address: 'address', apps: 'apps', banner: 'banner', description: 'description', email: 'email address', heading: 'section', logo: 'logo', picture: 'picture', sections: 'order and sections',
    until: 'last day', vouched: 'confirmation of the address', write_up: 'text', client_id: 'client id', client_secret_sha256: 'secret', redirect_uris: 'redirect addresses',
    post_logout_redirect_uris: 'addresses after a sign-out', token_endpoint_auth_method: 'how it sends the secret', id_token_signed_response_alg: 'signature', pkce_optional: 'PKCE',
    preauthorized: 'whether it asks people first', refresh: 'whether it stays signed in by itself', resources: 'resources', backchannel_logout_uri: 'address that is told of a sign-out',
    backchannel_logout_session_required: 'number of the session at a sign-out', role_claim: 'roles', device_grant: 'sign-in with a code', service: 'service that it belongs to', passkey_only: 'passkey only',
};
const WHY: Readonly<Record<string, string>> = {
    changed: 'Somebody else had changed it.',
    taken: 'The name or the address was taken.',
    missing: 'It was not there any more.',
    full: 'There was no room for more.',
    'last-admin': 'There has to be an administrator.',
    application: 'The settings did not fit.',
    group: 'The groups did not fit.',
    malformed: 'It was not understood.',
    'too-large': 'It was too large.',
    'step-up': 'It needed a new confirmation.',
    busy: 'The server was busy.',
};
export const WORDS = {
    open: 'Set out to do this. Whether it was done is not known.',
    missing: 'An entry is missing here',
    missingWhy: 'It was deleted from outside, or lost. An entry goes by itself only after a year.',
    unread: 'This entry cannot be read',
    unreadWhy: 'It is damaged, or a later version wrote it.',
    none: 'Nothing here. What administrators do is noted from this version on.',
    nothing: 'Nothing fits this filter.',
    year: 'Each entry stays for a year. What came before the first one is in the history of each administrator, on the page People.',
    sheet: 'The file holds all entries that fit the filter, older ones too. That a file was made is an entry as well.',
    valueless: 'Changed too, without the value here:',
    gone: 'There is no such entry. An entry goes after a year.',
} as const;

const named = (one: string, name: string): string => one.replace('{}', () => name);
/** Somebody by their name of today, and with the username of then. */
export const calledIn = ({ people }: Pick<World, 'people'>, id: string, username: string): string => {
    const name = people.find((one) => one.id === id)?.name;
    return name === undefined ? username || 'somebody who is gone' : username === '' ? name : `${name} (${username})`;
};
export const byOf = (shown: Pick<World, 'people'>, { who }: Entry): string =>
    who.kind === 'operator' ? "The operator's command" : who.kind === 'machine' ? (who.client_id || 'Machine client') : calledIn(shown, who.id, who.username);
export const titleOf = (shown: Pick<World, 'people'>, line: Line): string => {
    if (!('entry' in line)) return WORDS[line.lost];
    const { act, on } = line.entry;
    const kind = KINDS[on.kind];
    const name = on.kind === 'person' ? calledIn(shown, on.id, on.name) : on.name;
    return named(ACTS[act]?.[1] ?? 'Do something with {}', name === '' ? (kind?.one ?? 'something') : named(kind?.of ?? '{}', name));
};
export const endOf = ({ end }: Entry): { is: 'good' | 'pending' | 'off'; word: string; says: string } => {
    if (end === null) return { is: 'pending', word: 'Not known', says: WORDS.open };
    return end.why === null ? { is: 'good', word: 'Done', says: '' } : { is: 'off', word: 'Refused', says: WHY[end.why] ?? (end.why === '' ? '' : `The answer was: ${end.why}.`) };
};

const ROLES: Readonly<Record<string, string>> = { admin: 'Administrator', member: 'Member' };
const toWord = (shown: Pick<World, 'people'>, to: To): string => (to === 'everybody' ? 'Everybody' : [...to.groups.map((name) => `Group ${name}`), ...to.people.map((id) => calledIn(shown, id, ''))].join(', '));
/** A value before and after, in words. */
export type Told = { name: string; old: string; new: string };
const toldOf = (shown: Pick<World, 'people'>, { act, on }: Entry, change: Change): Told | null => {
    // what is new had nothing before
    const fresh = ['invited', 'set-up', 'group-made'].includes(act) || act.endsWith('-added');
    const two = <T>(name: string, { old, new: now }: { old: T | null; new: T | null }, none: string, word: (one: T) => string): Told => ({ name, old: old !== null ? word(old) : fresh ? '' : none, new: now === null ? none : word(now) });
    if (change.what === 'groups') return two({ person: 'Groups', application: 'Who can enter', service: 'Who sees it' }[on.kind] ?? 'Groups', change, 'Nothing', (groups) => groups.join(', ') || (on.kind === 'person' ? 'No group' : 'Nobody'));
    if (change.what === 'name') return two('Name', change, 'No name', (name) => name);
    if (change.what === 'role') return two('Role', change, 'Nothing', (role) => ROLES[role] ?? role);
    if (change.what === 'last-day') return two('Last day of access', change, 'No last day', lastDay);
    if (change.what === 'to') return { name: 'To', old: '', new: toWord(shown, change.to) };
    if (change.what === 'keys') return { name: change.leaked ? 'Keys that leaked' : 'Keys', old: change.kids.join(', '), new: 'New ones' };
    return change.what === 'backup' ? { name: 'Backup', old: '', new: `Of ${time(change.at)}` } : null;
};
export const changesOf = (shown: Pick<World, 'people'>, entry: Entry): Told[] => entry.changes.flatMap((change) => toldOf(shown, entry, change) ?? []);
/** What else was changed, by its name alone. All of something that is new is so, which says nothing. */
export const othersOf = ({ act, changes }: Entry): string[] => (act.endsWith('-added') && act !== 'picture-added' ? [] : changes.flatMap((change) => (change.what === 'setting' ? [SETTINGS[change.name] ?? 'something else'] : [])));
/** All that was changed, on one line. */
export const shortOf = (shown: Pick<World, 'people'>, entry: Entry): string => {
    const all = changesOf(shown, entry).map(({ name, old, new: now }) => `${name}: ${old === '' ? '' : `${old} → `}${now}`);
    const others = othersOf(entry).join(', ');
    return [...all, ...(others === '' ? [] : [`${others.charAt(0).toUpperCase()}${others.slice(1)}`])].join('. ');
};
/** What stands under an entry where there is no room for the other columns. */
export const underOf = (shown: Pick<World, 'people'>, line: Line): string => ('entry' in line ? [`${byOf(shown, line.entry)}, ${time(line.entry.at)}`, ...(line.entry.end?.why === null ? [] : [endOf(line.entry).word])].join('. ') : '');

/** Where the thing of an entry is today. Nothing for one that was removed then. */
export const thingAt = ({ act, on, changes, end }: Entry): { to: string; name: string } | null => {
    if ((act.endsWith('-removed') || act === 'deleted') && end?.why === null) return null;
    if (on.kind === 'person' && on.id !== '') return { to: `/admin${personAt({ at: 'person', id: on.id })}`, name: 'Open the account' };
    if (on.kind === 'application' && on.id !== '') return { to: `/applications${applicationAt({ at: 'application', id: on.id })}`, name: 'Open the application' };
    if (on.kind === 'service' && on.id !== '') return { to: `/services${serviceAt({ at: 'service', id: on.id })}`, name: 'Open the service' };
    const renamed = end?.why === null ? changes.find(({ what }) => what === 'name') : undefined;
    return on.kind === 'group' ? { to: `/groups${groupAt((renamed?.what === 'name' ? renamed.new : null) ?? on.name)}`, name: 'Open the group' } : null;
};
/** The filter that finds all there is about the thing of an entry. */
export const aboutOf = ({ on }: Entry): Partial<Filter> | null => {
    if (on.kind === 'person') return on.id === '' ? null : { person: on.id };
    const thing = on.kind === 'group' ? on.name : ['application', 'service'].includes(on.kind) ? on.id : '';
    return thing === '' ? null : { kind: on.kind, thing };
};

export type Option = { id: string; name: string };
const sorted = (all: readonly Option[]): Option[] => all.toSorted((a, b) => a.name.localeCompare(b.name, 'en', { sensitivity: 'base', numeric: true }));
/** What is chosen can be chosen still, also where it is gone by now. */
const withOwn = (none: string, all: readonly Option[], own: Option): Option[] => [{ id: '', name: none }, ...(own.id === '' || all.some(({ id }) => id === own.id) ? [] : [own]), ...all];
const entriesIn = ({ lines }: Pick<Shown, 'lines'>): Entry[] => (typeof lines === 'string' ? [] : lines.flatMap((line) => ('entry' in line ? [line.entry] : [])));
export const personOptions = (shown: Shown): Option[] => {
    const { people, filter: { person } } = shown;
    const names = entriesIn(shown).flatMap(({ who, on }) => [{ id: who.id, name: who.username }, ...(on.kind === 'person' ? [on] : [])]);
    return withOwn('Everybody', sorted(people.map(({ id, name, username }) => ({ id, name: `${name} (${username})` }))), { id: person, name: names.find(({ id }) => id === person)?.name || 'Somebody who is gone' });
};
export const kindOptions = (): Option[] => [{ id: '', name: 'Everything' }, ...Object.entries(KINDS).map(([id, { name }]) => ({ id, name }))];
export const actOptions = ({ filter: { kind } }: Pick<Shown, 'filter'>): Option[] => [{ id: '', name: 'Every act' }, ...Object.entries(ACTS).filter(([, [of]]) => kind === '' || of === kind).map(([id, [of, text]]) => ({ id, name: named(text, KINDS[of]?.one ?? '') }))];
/** One group, application or service. Nothing where the kind has no single ones. */
export const thingOptions = (shown: Shown): { label: string; all: Option[] } | null => {
    const { filter: { kind, thing }, things } = shown;
    const label = ({ group: 'Group', application: 'Application', service: 'Service' } as Partial<Record<string, string>>)[kind];
    if (label === undefined) return null;
    const all = kind === 'group' ? definedOf(shown).map(({ name }) => ({ id: name, name })) : (things[kind] ?? []);
    const name = entriesIn(shown).find(({ on }) => on.id === thing)?.on.name || (kind === 'group' ? thing : 'One that is gone');
    return { label, all: withOwn('All', sorted(all), { id: thing, name }) };
};
/** What the filter says, in words. */
export const filterWord = (shown: Shown): string => {
    const { person, kind, thing, act, from, until } = shown.filter;
    const nameIn = (all: readonly Option[], of: string): string[] => (of === '' ? [] : [all.find(({ id }) => id === of)?.name ?? of]);
    const on = (word: string, day: string): string[] => {
        const begins = beginOf(day);
        return begins === null ? [] : [`${word} ${new Date(begins * 1000).toLocaleDateString([], { dateStyle: 'medium' })}`];
    };
    return [...nameIn(personOptions(shown), person), ...nameIn(kindOptions(), kind), ...nameIn(thingOptions(shown)?.all ?? [], thing), ...nameIn(actOptions(shown), act), ...on('from', from), ...on('until', until)].join(', ');
};
export const shownWord = ({ lines, older }: Pick<Shown, 'lines' | 'older'>): string => {
    const n = entriesIn({ lines }).length;
    return `${counted(n, 'entry', 'entries')}${older === null ? '' : ', and older ones'}`;
};

const stamp = (seconds: number): string => new Date(seconds * 1000).toISOString();
const HEADS = ['Number', 'Time', 'What', 'Kind', 'Name', 'Id', 'Changes', 'By', 'Account id', 'Browser', 'Outcome', 'Why not', 'Reference'] as const;
/** The file: one line for each entry, and for each that is missing. */
export const sheetOf = (shown: Pick<World, 'people'>, lines: readonly Line[]): string[][] => [
    [...HEADS],
    ...lines.map((line): string[] => {
        const title = titleOf(shown, line);
        if (!('entry' in line)) return [String(line.number), '', title, ...HEADS.slice(3).map(() => '')];
        const { entry } = line;
        const { on, who, reference } = entry;
        const { word, says } = endOf(entry);
        return [String(line.number), stamp(entry.at), title, KINDS[on.kind]?.name ?? on.kind, on.name, on.id, shortOf(shown, entry), byOf(shown, entry), who.id, who.browser, word, says, reference];
    }),
];
