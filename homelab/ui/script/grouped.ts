import { BEGUN } from './administering.ts';
import type { Common } from './administering.ts';
import { GROUP_RULE, namesOf, peopleIn } from './group.ts';
import type { Application, Group, World } from './group.ts';
import { placed } from './look.ts';
import { counted } from './told.ts';

export type Asks = { act: 'make' | 'rename' | 'remove'; name: string };

export type Shown = Common & World & {
    /** The name of the group that is open. */
    open: string;
    asks: Asks | null;
    /** What the field of the question says instead of its rule. */
    wrong: string;
};
export const NONE: Shown = { ...BEGUN, groups: [], version: '', following: false, people: [], partly: false, open: '', asks: null, wrong: '' };

/** Null for the link that skips to the content, which leaves what is open as it is. */
export const placeOf = (address: string): string | null => {
    const hash = placed(new URL(address).hash);
    return hash === '#main' ? null : (/^#group=([a-z][a-z0-9-]{0,31})$/.exec(hash)?.[1] ?? '');
};
export const hashOf = (open: string): string => (open === '' ? '#groups' : `#group=${open}`);

export const straysOf = ({ groups }: Shown): Group[] => groups.filter(({ defined }) => !defined);
export const openedBy = ({ applications }: Group): Application[] => applications.filter(({ opens }) => opens);
const rolesBy = ({ applications }: Group): Application[] => applications.filter(({ role }) => role);

export const WORDS = {
    rule: GROUP_RULE,
    taken: 'There is a group with this name.',
    full: 'There can be no more than 512 groups. Remove one first.',
    declared: 'This group stands in the applications file, so it is renamed and removed there.',
    gone: 'It was removed or renamed.',
    follow: 'People, applications and services follow at once. An application that gives roles by the name of the group has to be told too.',
    following: 'People still follow the last rename or removal.',
    followed: 'It goes on by itself, and the change holds for everybody already. Do not go back to an older version until it is over.',
    unsure: 'Some of what it affects could not be read, so there may be more.',
    unread: 'What it affects could not be read, so nothing is asked yet.',
} as const;

const people = (n: number): string => counted(n, 'person', 'people');
export const usedBy = (one: Group): string => `${people(one.people)}, ${counted(openedBy(one).length, 'application', 'applications')}, ${counted(one.services.length, 'service', 'services')}`;
export const strayed = (shown: Shown, { name, people }: Group): string => `${name} is held by ${namesOf(peopleIn(shown, name)) || counted(people, 'person', 'people')}, but there is no such group.`;
export const made = (name: string, n: number): string => `${name} is made. ${n === 0 ? 'Nobody is added' : `${people(n)} held the name already`} and nothing uses it yet.`;
export const renamed = (from: string, to: string): string => `${from} is called ${to} now, everywhere.`;
export const removed = (name: string): string => `${name} is removed.`;

/** What names the group besides the services and the applications that it opens. */
export const besides = (group: Group): string[] => [
    ...rolesBy(group).map((one) => `${one.name} gives a role by this group.`),
    ...(group.messages > 0 ? [`${counted(group.messages, 'message', 'messages')} to this group can be read on the home page.`] : []),
];

/** What a group opens closes for those who come in through no other one. */
export const follows = (shown: Shown, name: string): string[] => {
    const group = shown.groups.find((one) => one.name === name);
    if (group === undefined) return [];
    const all = peopleIn(shown, name);
    const opened = openedBy(group);
    const [unseen, fewer] = [group.services.filter(({ only }) => only), group.services.filter(({ only }) => !only)];
    const lose = opened.flatMap((one) => {
        if (one.only) return [`Nobody can enter ${one.name} any more, since it has no other group.`];
        const others = shown.groups.filter((other) => other.name !== name && openedBy(other).some(({ id }) => id === one.id)).map((other) => other.name);
        const n = all.filter(({ groups }) => !groups.some((one) => others.includes(one))).length;
        return n === 0 ? [] : [`${people(n)} can no longer enter ${one.name}.`];
    });
    return [
        all.length === 0 ? 'Nobody is in it.' : `${counted(all.length, 'person leaves', 'people leave')} the group. Their accounts stay.`,
        ...lose,
        ...(opened.length > 0 && lose.length === 0 ? ['Nobody loses an application: everybody comes in through another group too.'] : []),
        ...rolesBy(group).map((one) => `${one.name} gives nobody a role by this group any more.`),
        ...(unseen.length > 0 ? [`Nobody sees ${namesOf(unseen)} on the home page any more, since ${unseen.length === 1 ? 'it has' : 'they have'} no other group.`] : []),
        ...(fewer.length > 0 ? [`${namesOf(fewer)}: seen by fewer people on the home page.`] : []),
        ...(group.messages > 0 ? [`${counted(group.messages, 'message to the group goes', 'messages to the group go')} with it.`] : []),
        ...(group.applications.length + group.services.length + group.messages === 0 ? ['Nothing uses it.'] : []),
        ...(shown.partly ? [WORDS.unsure] : []),
    ];
};
