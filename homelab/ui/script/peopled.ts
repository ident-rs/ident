import { through } from './access.ts';
import { BEGUN } from './administering.ts';
import type { Common } from './administering.ts';
import { differing } from './differs.ts';
import type { Difference, Field } from './differs.ts';
import { begunWith } from './drafting.ts';
import type { Drafted } from './drafting.ts';
import { nameOf } from './entry.ts';
import type { Row as Applied } from './entry.ts';
import { statusWord } from './group.ts';
import type { World } from './group.ts';
import { NEWCOMER, NOTHING } from './invitees.ts';
import type { Newcomer, Pasted } from './invitees.ts';
import type { Chosen, Running } from './many.ts';
import { EMPTY } from './messages.ts';
import type { Message, Typed } from './messages.ts';
import { clock, day } from './own.ts';
import { dayOf, endOf, hasJoined, isOver, LIST, sameGroups, statusOf } from './people.ts';
import type { Backup, Entry, Live, Part, Person, Place, Row } from './people.ts';
import { address } from './proof.ts';
import type { Turn } from './regroup.ts';
import { counted } from './told.ts';
import { time } from './when.ts';

/** What is edited of a person, and whether a new address is `vouched` for. */
export type Draft = { name: string; email: string; vouched: boolean; groups: string[]; day: string };
export type Many = Running & Turn & { act: 'groups' | 'day' | 'off' | 'out' | 'open' | 'invite'; day: string; never: boolean };
/** `id` is the session or the message that it is about. */
export type Asks = { act: 'leave' | 'save' | 'off' | 'out' | 'there' | 'role' | 'delete' | 'remove'; id: string };

type Read<T> = T | 'reading' | 'unread';
export type Shown = Common & Chosen<Many> & Drafted<Draft> & World & {
    lost: readonly Row[];
    applications: Read<readonly Applied[]>;
    backup: Backup;
    place: Place;
    part: Part;
    live: Read<readonly Live[]>;
    past: Read<readonly Entry[]>;
    /** The number that leads to the entries before `past`. */
    older: number | null;
    /** A link that the host gave for the person who is open. It is shown once. */
    link: string;
    newcomer: Newcomer;
    /** Whether a whole list of people is invited. */
    pasting: boolean;
    pasted: Pasted;
    messages: Read<readonly Message[]>;
    message: Typed;
    asks: Asks | null;
};

export const draftIn = (one: Person | undefined): Draft => ({ name: one?.name ?? '', email: one?.email ?? '', vouched: true, groups: one?.groups ?? [], day: one === undefined || one.end === null ? '' : dayOf(one.end) });
export const NONE: Shown = {
    ...BEGUN, groups: [], version: '', following: false, people: [], partly: false, lost: [], applications: 'reading', backup: { is: 'reading', at: null }, chosen: [], many: null,
    place: LIST, part: 'access', ...begunWith(draftIn(undefined)), live: 'reading', past: 'reading', older: null, link: '',
    newcomer: NEWCOMER, pasting: false, pasted: NOTHING, messages: 'reading', message: EMPTY, asks: null,
};

const isNamed = (one: Draft, other: Draft): boolean => one.name.trim() === other.name.trim() && address(one.email) === address(other.email);
const isLetIn = (one: Draft, other: Draft): boolean => sameGroups(one.groups, other.groups) && one.day === other.day;
export const same = (one: Draft, other: Draft): boolean => isNamed(one, other) && isLetIn(one, other);
/** The part with something typed in it, which is saved or undone before another one opens. */
export const typedIn = ({ from, draft }: Pick<Shown, 'from' | 'draft'>): 'access' | 'account' | null => (!isLetIn(from, draft) ? 'access' : isNamed(from, draft) ? null : 'account');
export const isTyped = (shown: Shown): boolean => {
    const { place, newcomer, pasted, message } = shown;
    if (place.at === 'person') return typedIn(shown) !== null;
    if (place.at === 'invite') return pasted.text.trim() !== '' || JSON.stringify({ ...newcomer, vouched: true }) !== JSON.stringify(NEWCOMER);
    return place.at === 'messages' && (message.text.trim() !== '' || message.day !== '' || message.groups.length + message.people.length > 0);
};

export const personIn = ({ people, place }: Pick<Shown, 'people' | 'place'>): Person | undefined => (place.at === 'person' ? people.find(({ id }) => id === place.id) : undefined);
/** How a list names somebody, or what stands for a name that is not known. */
export const calledIn = ({ people, lost, partly }: Pick<Shown, 'people' | 'lost' | 'partly'>, id: string): string =>
    people.find((one) => one.id === id)?.name ?? (lost.find((one) => one.id === id)?.username || (partly ? 'somebody who could not be read' : 'somebody who is gone'));

export const lastDay = (end: number): string => new Date((end - 1) * 1000).toLocaleDateString([], { dateStyle: 'medium' });
const begun = (text: string): string => `${text.charAt(0).toUpperCase()}${text.slice(1)}`;
/** The host knows it of those who are signed in somewhere, and no older than an hour. */
export const seenWord = ({ seen }: Person): string => (seen === null ? 'Not known' : begun(day(seen)));
export const invitedWord = ({ invited }: Person): string => (invited === null ? 'No open invitation known' : `Invitation open until ${time(invited)}`);
export const lockedWord = (one: Person): string => {
    const { ways } = one;
    if (ways === 'unread') return hasJoined(one) ? 'It is not known whether they are locked after wrong tries.' : '';
    return ways?.locked != null && ways.locked * 1000 > Date.now() ? `Locked until ${clock(ways.locked)} after wrong tries. A passkey still works.` : '';
};
/** Below a status: what more there is to know of it. */
export const statusMore = (one: Person): string => {
    if (one.held) return '';
    if (one.standing === 'pending') return one.invited === null ? 'No open invitation known' : `Open until ${lastDay(one.invited + 1).replaceAll(' ', '\u00a0')}`;
    return one.standing === 'active' && one.end !== null ? `Until ${lastDay(one.end)}` : '';
};

const DAY = 24 * 3600;
const before = (seconds: number | null, days: number): boolean => seconds !== null && Date.now() / 1000 - seconds > days * DAY;
const isIn = (one: Person): boolean => statusOf(one) === 'active';
type Kind<T> = { id: string; name: string; fits: (one: T) => boolean };
const OF_PEOPLE: readonly Kind<Person>[] = [
    { id: 'active', name: 'Active', fits: isIn },
    { id: 'invited', name: 'Invited', fits: (one) => statusOf(one) === 'pending' },
    { id: 'off', name: 'Off', fits: (one) => statusOf(one) === 'disabled' },
    { id: 'ended', name: 'Ended', fits: (one) => statusOf(one) === 'ended' },
    { id: 'held', name: 'Held', fits: ({ held }) => held },
    { id: 'admin', name: 'Administrators', fits: ({ admin }) => admin },
    { id: 'no-passkey', name: 'No passkey', fits: (one) => hasJoined(one) && !one.passkey },
    { id: 'password', name: 'Password only', fits: (one) => hasJoined(one) && one.pair && !one.passkey },
    { id: 'no-codes', name: 'No recovery codes', fits: (one) => hasJoined(one) && !one.codes },
    { id: 'unconfirmed', name: 'Address not confirmed', fits: ({ proof }) => proof === 'none' },
    { id: 'soon', name: 'Last day soon', fits: (one) => one.end !== null && !isOver(one) && one.standing !== 'disabled' && one.end - Date.now() / 1000 < 14 * DAY },
    { id: 'open', name: 'Invitation open', fits: (one) => one.standing === 'pending' && one.invited !== null },
    { id: 'no-invitation', name: 'No open invitation known', fits: (one) => one.standing === 'pending' && one.invited === null },
    { id: 'week', name: 'Not here this week', fits: (one) => isIn(one) && before(one.seen, 7) },
    { id: 'unseen', name: 'Last here not known', fits: (one) => isIn(one) && one.seen === null },
];

/** A row of the list. One without a person is an entry that is damaged or could not be read. */
export type Listed = Row;
/** What the list is narrowed to by a press. */
export const KINDS: readonly Kind<Listed>[] = [
    ...OF_PEOPLE.map(({ fits, ...kind }): Kind<Listed> => ({ ...kind, fits: ({ person }) => person !== null && fits(person) })),
    { id: 'cut', name: 'No account', fits: ({ read }) => read === 'missing' },
];
export const listedOf = ({ people, lost }: Pick<Shown, 'people' | 'lost'>): Listed[] => [...people.map((person): Row => ({ id: person.id, username: person.username, person, read: 'done' })), ...lost];
export const titleOf = ({ username, person, id }: Listed): string => person?.name ?? (username || id);
export const textOf = ({ username, person }: Listed): string => (person === null ? username : `${person.name} ${username} ${person.email} ${person.groups.join(' ')}`);
export const wordOf = ({ person, read }: Listed): string => (person !== null ? statusWord(person) : read === 'missing' ? 'No account' : 'Could not be read');
/** What stands under a name where there is no room for the other columns. */
export const underOf = (row: Listed): string => {
    const { person } = row;
    if (person === null) return wordOf(row);
    return [person.admin ? 'Administrator' : '', isIn(person) ? '' : statusWord(person), person.groups.join(', ') || 'No group'].filter(Boolean).join('. ');
};

export const WORDS = {
    own: 'This is your own account. You can lock yourself out here.',
    cut: 'An invitation or a deletion was cut short. Delete this. To invite them again, use another username.',
    missing: 'They have no account here any more.',
    elsewhere: 'An application may keep them signed in on its own, so end it there too.',
    unopened: 'A restore holds this account. Open it first.',
    off: 'Sign-in is off. Turn it on first, under Account.',
    over: 'Access has ended. Change the last day first, under Access.',
    joined: 'They have joined already, so they need no invitation.',
    groups: 'At most 96 groups.',
    lastAdmin: 'This is the last administrator. Make another one first.',
    passkey: 'This needs your passkey, and you have none yet. Add one under Your account.',
    taken: 'Another account has this address.',
    takenTwo: 'An account has this username or address, or had the username before.',
    mails: 'No more mail can be sent today. Make a link and give it to them yourself.',
    mailsOut: 'No more mail can be sent today.',
    unlinked: 'There was no clear answer, and the last link may not work. Make a new one.',
    invitedUnsure: 'There was no clear answer. If they are in the list, make a link there. If not, invite them again.',
    signedOut: 'It is done, and you are signed out.',
    vouch: 'Somebody else changed the address. Look at it before you confirm it.',
    unchanged: 'There is nothing to save.',
    again: 'Send them another invitation, under Sign-in.',
    overStill: 'Their last day is over. Change it under Access.',
    first: 'Paste a list first.',
    listFirst: 'There is a list under A list of people. Send it or empty it first.',
    crowded: 'There are 8 messages, and no more can stand. Remove one first.',
    unreached: 'One of them has no account any more, so nothing is sent.',
    malformed: 'This was not accepted, and nothing is changed. Look at what you typed.',
    notSent: 'What you changed meanwhile is not sent.',
    unsent: 'There was no answer, and the message is not under Sent. Send it again.',
} as const;
/** What each field takes. It stands below the field, and in the place of what is wrong. */
export const RULES: Readonly<Record<string, string>> = {
    name: '1 to 64 characters.',
    email: 'An address such as ada@example.com.',
    day: 'Today or later.',
    groups: WORDS.groups,
    'in-name': '1 to 64 characters.',
    'in-username': 'Small letters, digits, - and _, or a dot between two of them, a letter first, at most 32. It cannot be changed later.',
    'in-email': 'An address such as ada@example.com.',
    'in-day': 'Today or later.',
    'in-groups': WORDS.groups,
    'm-to': 'Choose at least one group or person. At most 96 groups and 128 people.',
    'm-text': '1 to 500 characters.',
    'm-day': 'Today or later.',
};
export const marked = (wrong: readonly string[]): Record<string, string> => Object.fromEntries(wrong.map((field) => [field, RULES[field] ?? '']));

const FIELDS: readonly Field<Draft>[] = [
    { name: 'Groups', keys: ['groups'], of: ({ groups }) => groups.toSorted() },
    { name: 'Last day of access', keys: ['day'], of: ({ day }) => (day === '' ? 'No last day' : lastDay(endOf(day) ?? 0)) },
    { name: 'Name', keys: ['name'], of: ({ name }) => name.trim() },
    { name: 'Email address', keys: ['email'], of: ({ email }) => address(email) },
];
export const fields = (): readonly Field<Draft>[] => FIELDS;
export const differences = ({ from, draft }: Pick<Shown, 'from' | 'draft'>, theirs: Draft): Difference[] => differing(FIELDS, from, draft, theirs);

/** What somebody with these groups can enter, each with the groups that open it. */
export const entered = (groups: readonly string[], rows: Shown['applications']): { row: Applied; by: string[] }[] =>
    (typeof rows === 'string' ? [] : rows.flatMap((row) => { const by = through(groups, row); return by === null ? [] : [{ row, by }]; }));
const namesIn = (groups: readonly string[], rows: Shown['applications']): string[] => entered(groups, rows).flatMap(({ row }) => (row.application === null ? [] : [nameOf(row.application)]));
/** Where it goes on if somebody is signed out here. */
export const elsewhere = ({ groups }: Person, rows: Shown['applications']): string => {
    const names = namesIn(groups, rows);
    return `${WORDS.elsewhere}${names.length > 0 ? ` They can enter ${names.join(', ')}.` : ''}`;
};
/** What follows once it is saved. */
export const follow = (shown: Shown): string => {
    const { from, draft, applications } = shown;
    const one = personIn(shown);
    if (typedIn(shown) === 'account') {
        if (address(from.email) === address(draft.email) || one?.held) return '';
        return one?.id === shown.me?.id ? 'You are signed out.' : one !== undefined && hasJoined(one) ? 'They are signed out here.' : `Their invitation ends. ${WORDS.again}`;
    }
    const [had, has] = [from, draft].map(({ groups }) => namesIn(groups, applications)) as [string[], string[]];
    const [opens, closes] = [has.filter((name) => !had.includes(name)), had.filter((name) => !has.includes(name))];
    return [opens.length > 0 ? `Opens ${opens.join(', ')}.` : '', closes.length > 0 ? `Closes ${closes.join(', ')}.` : ''].filter(Boolean).join(' ');
};
/** The groups of `other` beside those that are there, and what is said of it. */
export const copiedFrom = (draft: Draft, other: Person, defined: readonly string[], name: string): { groups: string[]; says: string } => {
    const [fresh, none] = [other.groups.filter((group) => defined.includes(group) && !draft.groups.includes(group)), other.groups.filter((group) => !defined.includes(group))];
    const says = fresh.length === 0 ? `${name} is in all groups of ${other.name} already.` : `${counted(fresh.length, 'group', 'groups')} of ${other.name} ${fresh.length === 1 ? 'is' : 'are'} added: ${fresh.join(', ')}. Not saved.`;
    return { groups: [...draft.groups, ...fresh], says: none.length === 0 ? says : `${says} ${none.join(', ')} is not copied, because there is no such group.` };
};

export const isLastAdmin = ({ people, partly }: Pick<Shown, 'people' | 'partly'>, one: Person): boolean => one.admin && isIn(one) && !partly && people.filter((other) => other.admin && isIn(other)).length === 1;
export const canLink = (one: Person): string => (one.held ? WORDS.unopened : one.standing === 'disabled' ? WORDS.off : one.standing === 'ended' ? WORDS.over : '');

/** What is asked before something that cannot be undone, or that hits the own account. */
export type Question = { title: string; act: string; says: string[] };
export const questionOf = (shown: Shown): Question | null => {
    const { asks, me, live, messages, draft, applications } = shown;
    const one = personIn(shown);
    if (asks?.act === 'remove') {
        const message = typeof messages === 'string' ? undefined : messages.find(({ id }) => id === asks.id);
        return message === undefined ? null : { title: 'Remove this message?', act: 'Remove', says: ['Then nobody sees it any more.'] };
    }
    if (asks?.act === 'delete' && one === undefined) {
        const { username } = shown.lost.find(({ id }) => id === shown.place.id) ?? { username: '' };
        return { title: `Delete ${username || 'this'} for good?`, act: 'Delete', says: ['This cannot be undone, and the username can never be used again.'] };
    }
    if (asks === null || one === undefined || asks.act === 'leave') return null;
    const own = one.id === me?.id;
    const joined = hasJoined(one);
    const still = joined && !own ? [elsewhere(one, applications)] : [];
    switch (asks.act) {
        case 'save':
            return { title: 'Change your own address?', act: 'Change the address', says: [`It becomes ${address(draft.email)}. You are signed out at once, here and everywhere else.`] };
        case 'off':
            return { title: `Turn off sign-in for ${one.name}?`, act: 'Turn off', says: [own ? 'This is your own account. You are signed out at once, and only another administrator can let you back in.' : joined ? 'They are signed out here and cannot sign in until you turn it on again.' : 'This ends their invitation.', ...still] };
        case 'out':
            return { title: `Sign out ${one.name}?`, act: 'Sign out', says: [own ? 'This is your own account. You are signed out at once, here and everywhere else.' : joined ? 'They can sign in again at once. Open links to their account end too.' : 'This ends their invitation too.', ...still] };
        case 'there': {
            const there = typeof live === 'string' ? undefined : live.find(({ id }) => id === asks.id);
            return there === undefined ? null : { title: `Sign out ${one.name} there?`, act: 'Sign out there', says: [`${there.browser}, last here ${day(there.last_seen)}. They stay signed in elsewhere.`, ...(own ? ['If it is where you are now, you are signed out.'] : [])] };
        }
        case 'role':
            return one.admin
                ? { title: `Make ${one.name} a member?`, act: 'Make member', says: [own ? 'You can then no longer open these pages. Another administrator has to change it back.' : 'They can then no longer open these pages. They keep their groups and stay signed in.', 'You confirm this with your passkey.'] }
                : {
                    title: `Make ${one.name} an administrator?`, act: 'Make administrator', says: [
                        'They can then change every person, service and application, and your account too.',
                        ...(joined ? ['They are signed out here and in the applications, and open links to their account end.'] : []),
                        ...(one.end !== null ? ['Their last day is taken away, since an administrator has none.'] : []),
                        ...(one.standing === 'ended' ? ['That lets them in again.'] : []),
                        'Mail does not help an administrator back in: only recovery codes, or another administrator.',
                        'You confirm this with your passkey.',
                    ],
                };
        case 'delete':
            return { title: `Delete ${one.name} for good?`, act: `Delete ${one.username}`, says: [`This cannot be undone, and the username ${one.username} can never be used again.`, ...(own ? ['This is your own account. You are signed out at once.'] : []), ...still, 'Their own history goes. What administrators did stays in the history of this service for a year.'] };
    }
};

/** One act on many: what it is, what it does, and what was done in the end. */
export const MANY: Readonly<Record<Many['act'], { title: (n: string) => string; over: (done: number, n: string) => string; act: (n: string) => string; says: string }>> = {
    groups: { title: (n) => `Groups of ${n}`, over: (done, n) => `Groups changed for ${done} of ${n}`, act: (n) => `Change the groups for ${n}`, says: 'The other groups of each person stay as they are.' },
    day: { title: (n) => `Last day of ${n}`, over: (done, n) => `Last day changed for ${done} of ${n}`, act: (n) => `Save the last day for ${n}`, says: 'They can sign in until the end of that day. Without a day their access does not end.' },
    off: { title: (n) => `Turn off sign-in for ${n}?`, over: (done, n) => `Sign-in turned off for ${done} of ${n}`, act: (n) => `Turn off for ${n}`, says: 'They are signed out here and cannot sign in until you turn it on again, on the page of each person. An invitation ends. An application may keep them signed in on its own, so end it there too.' },
    out: { title: (n) => `Sign out ${n}?`, over: (done, n) => `Signed out: ${done} of ${n}`, act: (n) => `Sign out ${n}`, says: 'They can sign in again at once. An application may keep them signed in on its own, so end it there too.' },
    open: { title: (n) => `Open the accounts of ${n}?`, over: (done, n) => `Opened: ${done} of ${n}`, act: (n) => `Open ${n}`, says: 'A restore holds them. Open them when you are sure that everybody still has what they sign in with, and that nobody else has it.' },
    invite: { title: (n) => `Invite ${n}`, over: (done, n) => `Invited: ${done} of ${n}`, act: (n) => `Invite ${n}`, says: '' },
};
export const LEFT = {
    own: 'This is your own account.',
    admin: 'An administrator has no last day.',
    pending: 'They have not joined yet, and it would end their invitation.',
    off: 'Sign-in is off. Turn it on, on their page.',
    gone: 'They are not there any more.',
    bare: 'In no group now.',
} as const;

export const openHeld = ({ people }: Pick<Shown, 'people'>): Person[] => people.filter((one) => one.held && one.standing !== 'disabled');
export const BACKUP: Readonly<Record<Backup['is'], (at: string) => string>> = {
    reading: () => 'Last backup: reading.',
    made: (at) => `Last backup: ${at}.`,
    overdue: (at) => `The backup is overdue. The last one was made ${at}.`,
    none: () => 'No backup has been made with the current key yet.',
    unread: () => 'Last backup: not known.',
    off: () => 'This service makes no backups. Turn on R2 in the Cloudflare account, then deploy again.',
};
export const backupSays = ({ is, at }: Backup): string => BACKUP[is](at === null ? '' : time(at));

/** To whom a message is, in words. */
const toWord = (shown: Shown, { to }: Message): string => {
    if (to === 'everybody') return to;
    const [groups, people] = 'several' in to ? [to.several.groups, to.several.people] : 'group' in to ? [[to.group], []] : [[], [to.person]];
    return [...(groups.length > 0 ? [`the ${groups.length === 1 ? 'group' : 'groups'} ${groups.join(', ')}`] : []), ...people.map((id) => calledIn(shown, id))].join(', ');
};
export const sentWord = (shown: Shown, one: Message): string => `To ${toWord(shown, one)}, by ${calledIn(shown, one.by)}, ${time(one.sent)}.${one.until === null ? '' : ` Last day ${lastDay(one.until)}.`}`;
export const saidOf = (name: string) => ({
    saved: `${name} is saved.`,
    unmailed: `${name} is saved, but the mail about the new address may be lost. Tell them yourself.`,
    moved: `${name} has the new address. ${WORDS.again}`,
    off: `Sign-in is off for ${name}.`,
    on: `Sign-in is on for ${name}.`,
    open: `The account of ${name} is open.`,
    vouched: `The address of ${name} is confirmed.`,
    out: `${name} is signed out here.`,
    uninvited: `The invitation of ${name} has ended.`,
    there: `${name} is signed out there.`,
    admin: `${name} is an administrator now.`,
    member: `${name} is a member now.`,
    deleted: `${name} is deleted.`,
    unpurged: `${name} is deleted, but some of the data may still be stored. Look into the log of this service.`,
    gone: `${name} is not there any more.`,
    linked: 'The link is ready. Give it to them yourself.',
    mailed: `The invitation is sent to ${name} again.`,
    invited: `${name} is invited by mail.`,
    invitedByLink: `${name} is invited. Give them the link below.`,
    unsure: `There was no answer. The page shows ${name} as saved now.`,
    unmailedInvite: `${name} is invited, but the mail may be lost. Make a link below and give it to them yourself.`,
}) as const;
