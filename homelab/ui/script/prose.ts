export type Piece = { kind: 'text' | 'strong' | 'code' | 'a'; text: string };
export type Block = { kind: 'h2' | 'p' | 'ul' | 'ol'; start: number; items: Piece[][] } | { kind: 'img'; id: string; says: string };
export type Heading = 'h2' | 'h3' | 'h4';
export type Picture = { at: string; width: number; height: number };

// a picture by the id that the host knows it by; one from elsewhere stays text
const PICTURE = /^!\[(.*)\]\(picture:([\w-]{22})\)\s*$/;

const MARKS = /\*\*([^*]+)\*\*|`([^`]+)`|(https:\/\/\S+)/g;
const HOST = /^https:\/\/\w/;
const PART = /\([\w.~:/?#@!$&',;=%+-]*\)|[\w.~:/?#@!$&',;=%+-]/y;
const CLOSING = '.,:;!?\'"’”»)]}>*';

/** No text where any other character follows, since a link cut there would lead elsewhere, and none for a name before the host, which reads as another host. */
const addressOf = (written: string): string => {
    let end = written.length;
    while (CLOSING.includes(written.charAt(end - 1))) end--;
    let at = HOST.exec(written)?.[0].length ?? 0;
    if (at === 0) return '';
    for (; at < end; at = PART.lastIndex) {
        PART.lastIndex = at;
        if (!PART.test(written)) return '';
    }
    const address = written.slice(0, at);
    if (!URL.canParse(address)) return '';
    const { username, password } = new URL(address);
    return username === '' && password === '' ? address : '';
};

export const piecesOf = (line: string): Piece[] => {
    const pieces: Piece[] = [];
    let at = 0;
    for (const found of line.matchAll(MARKS)) {
        const [written, strong, code, run] = found;
        const whole = run === undefined ? written : addressOf(run);
        if (whole === '') continue;
        if (found.index > at) pieces.push({ kind: 'text', text: line.slice(at, found.index) });
        pieces.push(strong !== undefined ? { kind: 'strong', text: strong } : code !== undefined ? { kind: 'code', text: code } : { kind: 'a', text: whole });
        at = found.index + whole.length;
    }
    if (at < line.length) pieces.push({ kind: 'text', text: line.slice(at) });
    return pieces;
};

export const blocksOf = (text: string): Block[] => {
    const blocks: Block[] = [];
    let last: Exclude<Block, { kind: 'img' }> | null = null;
    let lines: string[] = [];
    const end = (): void => {
        if (lines.length > 0) blocks.push({ kind: 'p', start: 1, items: [piecesOf(lines.join('\n'))] });
        [lines, last] = [[], null];
    };
    const put = (kind: 'h2' | 'ul' | 'ol', line: string, start = 1): void => {
        if (lines.length > 0) end();
        const items = piecesOf(line);
        if (last?.kind === kind && kind !== 'h2' && (kind !== 'ol' || last.start + last.items.length === start)) last.items.push(items);
        else blocks.push((last = { kind, start, items: [items] }));
    };
    for (const line of text.split('\n')) {
        const [, mark = '', rest = ''] = /^(##|-|\d{1,3}\.) +(\S.*)$/.exec(line) ?? [];
        const [, says = '', id = ''] = PICTURE.exec(line) ?? [];
        if (line.trim() === '') end();
        else if (id !== '') {
            end();
            blocks.push({ kind: 'img', id, says });
        }
        else if (mark === '') lines.push(line);
        else if (mark === '##') put('h2', rest);
        else if (mark === '-') put('ul', rest);
        else put('ol', rest, Number.parseInt(mark, 10));
    }
    end();
    return blocks;
};
