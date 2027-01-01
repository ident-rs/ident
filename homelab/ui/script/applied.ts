import { entering, lostOrWon, moved } from './access.ts';
import { BEGUN } from './administering.ts';
import type { Common } from './administering.ts';
import { differing } from './differs.ts';
import type { Difference, Field } from './differs.ts';
import { anew, draftOf, EMPTY, linesOf, LIST, mended, nameOf, same } from './entry.ts';
import type { Draft, Made, Place, Ready, Row, Untold } from './entry.ts';
import { begunWith } from './drafting.ts';
import type { Drafted } from './drafting.ts';
import { GROUP_RULE } from './group.ts';
import type { World } from './group.ts';
import { MANY, movedBy, movedWords } from './regroup.ts';
import type { Chosen, Many } from './regroup.ts';
import { counted, TOLD } from './told.ts';
import { time } from './when.ts';

export type Shown = Common & Chosen & Drafted<Draft> & Pick<World, 'groups' | 'people' | 'partly'> & {
    rows: readonly Row[];
    version: number | null;
    issuer: string;
    algorithms: readonly string[];
    signs_from: number | null;
    devices: boolean;
    untold: readonly Untold[];
    known: readonly Ready[] | 'reading' | 'unread';
    place: Place;
    made: Made | null;
    asks: 'renew' | 'remove' | 'leave' | null;
};
export const NONE: Shown = {
    ...BEGUN, rows: [], version: null, issuer: '', algorithms: [], signs_from: null, devices: false, groups: [], people: [], partly: false, untold: [], known: 'reading',
    ...begunWith(EMPTY), place: LIST, made: null, asks: null, chosen: [], many: null,
};

export const WORDS = {
    gone: 'It was removed.',
    damaged: 'The list of the added applications is damaged. It is made again within the hour, so nothing can be changed until then.',
    unreadable: 'This release cannot read how it is stored. Remove it, and add it again.',
    unnamed: 'An application that cannot be read',
    fault: 'Nobody can sign in to it',
    nobody: 'Nobody can enter. Pick at least one group.',
    nobodyNew: 'Without a group nobody can enter, not even you.',
    nobodyFile: 'Nobody can enter. The file names no groups for it.',
    file: 'This one is from the file that was given with',
    fileAfter: 'Change it in that file and deploy again.',
    mend: 'Save it again to repair it.',
    anew: 'Once you save this, it begins anew, as if it were removed and added again: what it was allowed ends, and people have to allow it again.',
    unchanged: 'There is nothing to save.',
    orphaned: 'Somebody removed this application meanwhile. What you typed is still here: add it as a new one, or close it.',
    unmade: 'Somebody changed the applications meanwhile, perhaps this secret, so no new one is made. Ask them before you repeat it.',
    unseen: 'There was no clear answer, so the secret of this application was not shown. Make a new one below.',
    unsureNew: 'There was no clear answer. If the application is not in the list, add it again.',
    full: 'There can be no more than 64 added applications. Remove one first.',
    large: 'This is too much for one application, and nothing is changed. Shorten the addresses.',
    malformed: 'This was not accepted, and nothing is changed. Look at the addresses first.',
    taken: 'Another application has this ID.',
    sheet: 'The file holds everybody, whatever the filter says: one line for each person, application and group.',
    fromFile: 'It is from the file of the deployment, so it is changed there.',
    nobodyNow: 'Nobody can enter it now.',
} as const;
export const added = (name: string): string => `${name} is added.`;
export const saved = (name: string): string => `${name} is saved.`;
export const removed = (name: string): string => `${name} is removed.`;
export const gone = (name: string): string => `${name || 'This application'} is not there any more.`;
export const renewed = (name: string): string => `${name} has a new secret.`;

/** What is said as long as no key signs. The time is the next full minute. */
export const waits = ({ algorithms, signs_from }: Pick<Shown, 'algorithms' | 'signs_from'>): string =>
    algorithms.length > 0 ? '' : `The signing keys are being prepared. Applications can be added ${signs_from === null ? 'within an hour and a half' : `from ${time(Math.ceil(signs_from / 60) * 60)}`}.`;

/** What each field takes. It stands below the field, and in the place of what is wrong. */
export const RULES: Readonly<Record<string, string>> = {
    address: 'A whole address with https://, such as https://photos.example. One with http:// does not work here.',
    name: '1 to 64 characters.',
    redirects: '1 to 8 whole addresses with https://, one on each line.',
    group: MANY.groups,
    'new-group': GROUP_RULE,
    'client-id': '1 to 255 letters, digits and signs, without a blank, and not in use.',
    after: 'At most 8 whole addresses with https://, one on each line.',
    logout: 'A whole address with https://, or nothing.',
    alg: 'Choose another one.',
    claim: '1 to 128 letters, digits and signs, and no name that a standard uses.',
};
export const ruleOf = (field: string): string => RULES[field] ?? (field.endsWith('-group') ? 'Pick a group, and each group once.' : 'The role as the application calls it.');
/** Whether one of the fields is in the part of the form that is folded. */
export const isFolded = (wrong: Shown['wrong'], withReady: boolean): boolean => Object.keys(wrong).some((field) => !['address', 'group', 'new-group', ...(withReady ? [] : ['name', 'redirects'])].includes(field));

const whether = (yes: boolean): string => (yes ? 'Yes' : 'No');
export const METHODS = { client_secret_basic: 'In the header (client_secret_basic)', client_secret_post: 'In the form (client_secret_post)' } as const;
/** All that can be edited, by the names it has on the page. */
export const FIELDS: readonly Field<Draft>[] = [
    { name: 'Name', keys: ['name'], of: ({ name }) => name },
    { name: 'Who can enter', keys: ['groups'], of: ({ groups }) => (groups.length === 0 ? 'Nobody' : [...groups].sort()) },
    { name: 'Passkey only', keys: ['passkey_only'], of: ({ passkey_only }) => whether(passkey_only) },
    { name: 'Redirect addresses', keys: ['redirects'], of: ({ redirects }) => linesOf(redirects) },
    { name: 'Where it runs', keys: ['secret', 'method'], of: ({ secret, method }) => (secret ? ['On a server', `Secret: ${METHODS[method as keyof typeof METHODS] ?? method}`] : 'Only on people\'s devices') },
    { name: 'It cannot do PKCE', keys: ['pkce_optional'], of: ({ secret, pkce_optional }) => whether(secret && pkce_optional) },
    { name: 'Do not ask people first', keys: ['preauthorized'], of: ({ secret, preauthorized }) => whether(secret && preauthorized) },
    { name: 'Addresses after a sign-out', keys: ['after'], of: ({ after }) => linesOf(after) },
    { name: 'Address that is told of a sign-out', keys: ['logout', 'logout_session'], of: ({ logout, logout_session }) => (logout.trim() === '' ? '' : [logout.trim(), ...(logout_session ? ['With the number of the session'] : [])]) },
    { name: 'Signature', keys: ['alg'], of: ({ alg }) => alg },
    { name: 'It stays signed in by itself', keys: ['refresh'], of: ({ refresh }) => whether(refresh) },
    { name: 'People can sign in with a code', keys: ['device_grant'], of: ({ device_grant }) => whether(device_grant) },
    { name: 'Roles in the application', keys: ['claim', 'roles'], of: ({ claim, roles }) => roles.filter(({ group }) => group.trim() !== '').map(({ group, value }) => `${group}: ${value} (${claim})`) },
];
/** What an application of the file has, as far as it is not as usual. */
export const settingsOf = (draft: Draft): { name: string; lines: readonly string[] }[] =>
    FIELDS.filter(({ name, of }) => name !== 'Who can enter' && (['Redirect addresses', 'Where it runs', 'Signature'].includes(name) || JSON.stringify(of(draft)) !== JSON.stringify(of(EMPTY)))).map(({ name, of }) => ({ name, lines: [of(draft)].flat() }));

export const rowOf = ({ rows, place }: Pick<Shown, 'rows' | 'place'>): Row | undefined => (place.at === 'application' ? rows.find(({ id }) => id === place.id) : undefined);
export const titleOf = ({ application }: Row): string => (application === null ? WORDS.unnamed : nameOf(application));
export const isTyped = ({ place, from, draft, adding }: Shown): boolean => place.at !== 'list' && (adding.trim() !== '' || !same(draft, from));
export const holdsSecret = ({ made }: Shown): boolean => made !== null && made.secret !== '';
export const mends = (shown: Shown): boolean => mended(rowOf(shown), shown.algorithms);
export const beginsAnew = ({ draft, ...shown }: Shown): boolean => anew(rowOf(shown), draft);
/** What follows for people once it is saved. */
export const follow = (shown: Shown): string => {
    const row = rowOf(shown);
    const { lost, won } = moved(shown.people, row === undefined || row.fault !== '' ? [] : shown.from.groups, shown.draft.groups);
    return [...(mends(shown) ? [WORDS.mend] : []), ...(shown.partly ? [] : [lostOrWon(lost.length, won.length)])].filter(Boolean).join(' ');
};
export const differences = ({ from, draft }: Shown, theirs: Draft): Difference[] => differing(FIELDS, from, draft, theirs);

export const entersWord = ({ application }: Row): string => application?.groups?.join(', ') || 'Nobody';
export const underOf = ({ people, partly }: Shown, row: Row): string => (row.fault === '' && !partly ? `${entersWord(row)}. ${counted(entering(people, row).length, 'person', 'people')}` : entersWord(row));

/** Who loses it with a removal. */
export const losing = ({ people, partly }: Shown, row: Row): string => {
    if (partly) return TOLD.partly;
    const n = entering(people, row).length;
    return n === 0 ? 'Nobody can enter it today.' : `${counted(n, 'person', 'people')} cannot sign in to it any more.`;
};

/** Who can enter fewer or more of the applications chosen by then. */
export const manyFollow = ({ rows, people, partly }: Shown, many: Many): string => {
    if (partly || many.groups.length === 0) return '';
    const all = rows.flatMap(({ id, declared, application, fault }) => (!declared && application !== null && fault === '' && many.all.some((one) => one.id === id) ? [application.groups ?? []] : []));
    return movedWords(movedBy(people, all, many), 'enter');
};
export const draftIn = (row: Row | undefined): Draft => (row?.application ? draftOf(row.application) : EMPTY);
