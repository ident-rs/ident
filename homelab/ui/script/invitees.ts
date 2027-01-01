import { definedOf } from './group.ts';
import type { World } from './group.ts';
import { faults, tidy } from './names.ts';
import type { Names } from './names.ts';
import type { Row } from './people.ts';

/** What the form for one person holds. */
export type Newcomer = Names & { vouched: boolean; admin: boolean; groups: string[]; day: string };
export const NEWCOMER: Newcomer = { name: '', username: '', email: '', vouched: true, admin: false, groups: [], day: '' };

/** One line of a list, by its number in it. It can be sent if it has no `fault`. */
export type Line = Names & { n: number; groups: string[]; fault: string };
/** `lines` is null until what is there now is checked. */
export type Pasted = { text: string; groups: string[]; lines: Line[] | null };
export const NOTHING: Pasted = { text: '', groups: [], lines: null };

/** As many as the host sends on a day. */
const MAILS = 100;
export const FAULTS = {
    name: 'The name is missing or too long',
    email: 'This is not an email address',
    username: 'This username cannot be used',
    had: 'An account has this address already',
    taken: 'This username is taken',
    mails: 'No more mail can be sent today',
} as const;

type Known = Pick<World, 'groups' | 'people'> & { lost: readonly Row[] };
export const usernamesIn = ({ people, lost }: Pick<Known, 'people' | 'lost'>): string[] => [...people, ...lost].map(({ username }) => username);

const partsOf = (line: string, by: string): string[] => {
    const parts = [''];
    let quoted = false;
    for (const sign of line) {
        if (sign === '"') quoted = !quoted;
        else if (sign === by && !quoted) parts.push('');
        else parts[parts.length - 1] += sign;
    }
    return parts.map((one) => one.trim());
};
const plain = (name: string): string => name.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase().replace(/[^a-z0-9 ]/g, '').trim().replace(/ +/g, ' ');

/** A line for each person, with tabs, semicolons or commas between the parts, as a spreadsheet gives them. */
export const linesOf = (text: string, known: Known): Line[] => {
    const groups = definedOf(known).map(({ name }) => name);
    const names = usernamesIn(known);
    const all: Line[] = [];
    for (const [at, line] of text.split(/\r?\n/).entries()) {
        if (line.trim() === '') continue;
        const [name = '', email = '', wanted = '', ...more] = partsOf(line, line.includes('\t') ? '\t' : line.includes(';') ? ';' : ',');
        if (at === 0 && /^e-?mail/i.test(email)) continue;
        const taken = (one: string): boolean => names.includes(one) || all.some(({ username }) => username === one);
        const [first = ''] = plain(name).split(' ');
        const own = tidy({ name, email, username: wanted !== '' ? wanted : taken(first) ? plain(name).replaceAll(' ', '.') : first });
        const into = [...new Set(more.join(' ').split(/\s+/).filter(Boolean))];
        const unknown = into.filter((group) => !groups.includes(group));
        const wrong = faults(own);
        const before = all.find((one) => one.email === own.email);
        const fault = wrong.includes('name') ? FAULTS.name
            : wrong.includes('email') ? FAULTS.email
            : known.people.some((one) => one.email === own.email) ? FAULTS.had
            : before !== undefined ? `The same address as in line ${before.n}`
            : wrong.includes('username') ? FAULTS.username
            : taken(own.username) ? FAULTS.taken
            : unknown.length > 0 ? `There is no group ${unknown.join(', ')}`
            : all.filter((one) => one.fault === '').length >= MAILS ? FAULTS.mails : '';
        all.push({ ...own, n: at + 1, groups: into, fault });
    }
    return all;
};
/** What is left of a list once the lines with these numbers are sent. */
export const without = (text: string, sent: readonly number[]): string => text.split(/\r?\n/).filter((line, at) => line.trim() !== '' && !sent.includes(at + 1)).join('\n');
