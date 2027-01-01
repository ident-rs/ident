import { LAST } from './marks.ts';
import type { Block, Piece } from './prose.ts';

const SKIPPED = ['HEAD', 'STYLE', 'SCRIPT', 'TEMPLATE', 'NOSCRIPT', 'TITLE', 'IMG', 'SVG'];
const APART = ['ADDRESS', 'ARTICLE', 'ASIDE', 'BLOCKQUOTE', 'CAPTION', 'DD', 'DETAILS', 'DIV', 'DL', 'DT', 'FIGCAPTION', 'FIGURE', 'FOOTER', 'FORM', 'H1', 'H2', 'H3', 'H4', 'H5', 'H6', 'HEADER', 'HR', 'LI', 'MAIN', 'NAV', 'OL', 'P', 'PRE', 'SECTION', 'SUMMARY', 'TABLE', 'TR', 'UL'];
const STRONG = ['B', 'STRONG'];
const CODE = ['CODE', 'KBD', 'PRE', 'SAMP', 'TT'];

/** `steps` has the number of the next step, since a list of something else may stand between two. */
type Worn = { kind: Piece['kind']; as: 'h2' | 'p' | 'ul' | 'ol'; steps: { next: number }; exact: boolean };
const holds = (node: Node): boolean => [...node.childNodes].some((one) => APART.includes(one.nodeName) || holds(one));

/** What of a page from elsewhere can be said with our marks. All else stays as its words, and a picture goes. */
export const blocksIn = (page: Node): Block[] => {
    const blocks: Block[] = [];
    let line: Piece[] = [];
    let item = false;
    const end = ({ as, steps }: Worn): void => {
        const now = line.map(({ kind, text }) => ({ kind, text: as === 'p' ? text : text.replaceAll('\n', ' ') }));
        line = [];
        const [first, last] = [now[0], now.at(-1)];
        if (first === undefined || last === undefined || now.every(({ text }) => text.trim() === '')) return;
        first.text = first.text.trimStart();
        last.text = last.text.trimEnd();
        const before = blocks.at(-1);
        // the paragraphs of one entry are entries too
        if (item && before?.kind === as && (as === 'ul' || as === 'ol')) before.items.push(now);
        else blocks.push({ kind: as, start: as === 'ol' ? steps.next : 1, items: [now] });
        if (as === 'ol') steps.next++;
        item = as === 'ul' || as === 'ol';
    };
    const walk = (node: Node, worn: Worn): void => {
        const name = node.nodeName.toUpperCase();
        if (SKIPPED.includes(name)) return;
        if (name === '#TEXT') {
            const said = (node.textContent ?? '').replace(/\u00a0/g, ' ');
            const before = line.at(-1)?.text ?? '\n';
            const text = worn.exact ? said : said.replace(/\s+/g, ' ').replace(/\s$/.test(before) ? /^ / : /^$/, '');
            if (text !== '') line.push({ kind: worn.kind, text });
            return;
        }
        if (name === 'BR') return void line.push({ kind: 'text', text: '\n' });
        const apart = APART.includes(name);
        if (apart) end(worn);
        // a list of the same kind within a list goes on with it
        const within = worn.as === (name === 'UL' ? 'ul' : name === 'OL' ? 'ol' : null);
        if ((name === 'UL' || name === 'OL') && !within) item = false;
        const now: Worn = {
            kind: CODE.includes(name) ? 'code' : STRONG.includes(name) && worn.kind !== 'code' && !holds(node) ? 'strong' : worn.kind,
            as: /^H[1-6]$/.test(name) ? 'h2' : name === 'UL' ? 'ul' : name === 'OL' ? 'ol' : worn.as,
            steps: name === 'OL' && !within ? { next: Math.min(Math.max((node as HTMLOListElement).start || 1, 0), LAST) } : worn.steps,
            exact: worn.exact || name === 'PRE',
        };
        for (const one of node.childNodes) walk(one, now);
        if (apart) end(now);
        if (name === 'TD' || name === 'TH') line.push({ kind: 'text', text: ' ' });
    };
    const whole: Worn = { kind: 'text', as: 'p', steps: { next: 1 }, exact: false };
    walk(page, whole);
    end(whole);
    return blocks;
};
