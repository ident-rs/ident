import type { Answer, Refusal } from './api.ts';
import { pageOf } from './people.ts';
import type { Person, Row } from './people.ts';

/** Every page of a list that holds people, and the people in their order. They are not `whole` if one of them could not be read. `lost` are the entries without a person. */
export const everyone = async (ask: (method: string, path: string) => Promise<Answer>, path: string): Promise<{ pages: unknown[]; people: Person[]; lost: Row[]; whole: boolean } | { refusal: Refusal }> => {
    const pages: unknown[] = [];
    const people: Person[] = [];
    const lost: Row[] = [];
    for (let next: number | null = null; ; ) {
        const answer: Answer = await ask('GET', `${path}${next === null ? '' : `?page=${next}`}`);
        if ('refusal' in answer) return answer;
        const page = pageOf(answer.body);
        if (page === null) return { refusal: { reason: 'failed', seconds: '' } };
        pages.push(answer.body);
        for (const row of page.users) {
            if (row.person === null) lost.push(row);
            else people.push(row.person);
        }
        // one that is missing is no person
        if (page.next === null) return { pages, people, lost, whole: lost.every(({ read }) => read === 'missing') };
        next = page.next;
    }
};
