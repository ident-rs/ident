import { member } from './answer.ts';
import { count, id, list, text } from './own.ts';
import { endOf, isAhead, wordsIn } from './people.ts';

export type To = 'everybody' | { group: string } | { person: string } | { several: { groups: string[]; people: string[] } };

/** `until` is the second from which it is over, or null for never. */
export type Message = { id: string; by: string; sent: number; until: number | null; to: To; text: string };

/** What the form holds. */
export type Typed = { to: 'everybody' | 'some'; groups: string[]; people: string[]; text: string; day: string };
export const EMPTY: Typed = { to: 'everybody', groups: [], people: [], text: '', day: '' };

export type Draft = { to: To; text: string; until?: number };

/** As many as the host keeps at a time. */
export const MOST = 8;

/** One group or one person is said as such, which a release before this one reads too. */
const addressed = ({ to, groups, people }: Typed): To => {
    if (to === 'everybody') return to;
    const [[group], [person]] = [groups, people];
    if (group !== undefined && groups.length + people.length === 1) return { group };
    if (person !== undefined && groups.length + people.length === 1) return { person };
    return { several: { groups: [...groups].sort(), people: [...people].sort() } };
};
/** The text as it is sent. A space before its first line stays, since it may keep that from being read as a heading or a list. */
export const textOf = (typed: string): string => typed.trimEnd().replace(/^\s*\n/, '');
export const draftOf = (typed: Typed): Draft => {
    const until = endOf(typed.day);
    return { to: addressed(typed), text: textOf(typed.text), ...(until !== null && { until }) };
};
/** What stays in the form once `sent` is there: what was typed meanwhile, but never the same text, so that it does not go out twice. */
export const restOf = (typed: Typed, sent: Draft): Typed => {
    const now = draftOf(typed);
    if (now.text !== sent.text) return typed;
    return now.until === sent.until && said(now.to) === said(sent.to) ? EMPTY : { ...typed, text: '' };
};

/** The fields that the host would refuse. */
export const faults = (typed: Typed): string[] => {
    const { to, groups, people, day } = typed;
    const { text, until } = draftOf(typed);
    const wrong: string[] = [];
    if (to === 'some' && (groups.length + people.length === 0 || groups.length > 96 || people.length > 128)) wrong.push('m-to');
    if (text === '' || [...text].length > 500 || /[^\P{Cc}\n\t]/u.test(text)) wrong.push('m-text');
    if (day !== '' && !isAhead(until ?? null)) wrong.push('m-day');
    return wrong;
};

const toOf = (json: unknown): To => {
    if (json === 'everybody') return json;
    const several = member(json, 'several');
    if (several !== undefined) return { several: { groups: wordsIn(several, 'groups'), people: wordsIn(several, 'people') } };
    return member(json, 'group') === undefined ? { person: text(json, 'person') } : { group: text(json, 'group') };
};
export const messagesOf = (json: unknown): Message[] | null => {
    try {
        return list(json, 'messages', (one) => ({
            id: id(one),
            by: text(one, 'by'),
            sent: count(one, 'sent'),
            until: member(one, 'until') === undefined ? null : count(one, 'until'),
            to: toOf(member(one, 'to')),
            text: text(one, 'text'),
        }));
    } catch {
        return null;
    }
};

/** The host keeps the receivers in an order of its own. */
const said = (to: To): string => JSON.stringify(typeof to === 'object' && 'several' in to ? [to.several.groups, to.several.people].map((one) => one.toSorted()) : to);
export const holds = (messages: readonly Message[], { to, text, until }: Draft, by: string): boolean =>
    messages.some((one) => one.by === by && one.text === text && one.until === (until ?? null) && said(one.to) === said(to));
