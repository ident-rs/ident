export type Change = { from: number; to: number; put: string; start: number; end: number };
export type Kind = 'heading' | 'list' | 'steps' | 'strong' | 'code' | 'link';
export type Stood = { id: string; says: string };

// the marks that script/prose.ts reads
const START = /^(?:## |- |(\d{1,3})\. ) */;
const AROUND = { strong: ['**', '**', /\*\*([^*]*)\*\*/g], code: ['`', '`', /`([^`]*)`/g], link: ['https://', '', /https:\/\/(\S*)/g] } as const;
const PICTURE = /^!\[(.*)\]\(picture:([\w-]{22})\)(?=\s*$)/;
const STANDS = /^\[picture (\d+)\](?=\s*$)/;
const NAMED = /\[picture (\d{1,6})\]?/g;

const numberOf = (line: string): number => Number(STANDS.exec(line)?.[1] ?? 0);
const kindOf = (line: string): Kind | null => {
    const [first] = START.exec(line) ?? [''];
    return first === '' ? null : first.startsWith('#') ? 'heading' : first.startsWith('-') ? 'list' : 'steps';
};
const linesAt = (text: string, start: number, end: number): [from: number, to: number] => {
    const last = end > start && text[end - 1] === '\n' ? end - 1 : end;
    const to = text.indexOf('\n', last);
    return [text.slice(0, start).lastIndexOf('\n') + 1, to < 0 ? text.length : to];
};
const onward = (text: string, at: number, step: number): string => {
    let n = step;
    return (/^(?:\n\d{1,3}\. .*)*/.exec(text.slice(at))?.[0] ?? '').replace(/\n\d{1,3}(?=\. )/g, () => `\n${++n}`);
};

export const numbersIn = (text: string): number[] => [...text.matchAll(NAMED)].map(([, n]) => Number(n));
export const stoodIn = (write_up: string): { text: string; pictures: Map<number, Stood> } => {
    const lines = write_up.split('\n');
    // words that read so already stay the text they are
    const taken = numbersIn(write_up);
    const pictures = new Map<number, Stood>();
    let n = 0;
    const text = lines.map((line) =>
        line.replace(PICTURE, (_, says: string, id: string) => {
            do n++;
            while (taken.includes(n));
            pictures.set(n, { id, says });
            return `[picture ${n}]`;
        }),
    );
    return { text: text.join('\n'), pictures };
};
export const writtenOut = (text: string, pictures: ReadonlyMap<number, Stood>): string =>
    text.split('\n').map((line) => {
        const stood = pictures.get(numberOf(line));
        return stood === undefined ? line : line.replace(STANDS, () => `![${stood.says}](picture:${stood.id})`);
    }).join('\n');
export const picturesIn = (text: string, pictures: ReadonlyMap<number, Stood>): number[] =>
    text.split('\n').flatMap((line) => (pictures.has(numberOf(line)) ? numberOf(line) : PICTURE.test(line) ? 0 : []));
/** Where a picture is named that does not have its line for itself, and so would be saved as words. */
export const strayed = (text: string, pictures: ReadonlyMap<number, Stood>): { n: number; from: number; to: number } | null => {
    for (const { 0: { length }, 1: n, index } of text.matchAll(NAMED)) {
        if (pictures.has(Number(n)) && numberOf(text.slice(...linesAt(text, index, index))) === 0) return { n: Number(n), from: index, to: index + length };
    }
    return null;
};

const spanAt = (text: string, start: number, end: number, kind: keyof typeof AROUND): { from: number; to: number; inner: string } | null => {
    const [from, to] = linesAt(text, start, end);
    for (const { 0: whole, 1: inner = '', index } of text.slice(from, to).matchAll(AROUND[kind][2])) {
        const at = from + index;
        if (at <= start && end <= at + whole.length) return { from: at, to: at + whole.length, inner };
    }
    return null;
};
export const marksAt = (text: string, start: number, end: number): Kind[] => {
    const lines = text.slice(...linesAt(text, start, end)).split('\n').filter((line) => line.trim() !== '' && numberOf(line) === 0);
    const kind = kindOf(lines[0] ?? '');
    return [...(kind !== null && lines.every((line) => kindOf(line) === kind) ? [kind] : []), ...(['strong', 'code', 'link'] as const).filter((one) => spanAt(text, start, end, one) !== null)];
};

export const lined = (text: string, start: number, end: number, kind: 'heading' | 'list' | 'steps'): Change => {
    const [from, to] = linesAt(text, start, end);
    const lines = text.slice(from, to).split('\n');
    const back = marksAt(text, start, end).includes(kind);
    let n = Number(/(?:^|\n)(\d{1,3})\. .*\n$/.exec(text.slice(0, from))?.[1] ?? 0);
    const first = (): string => (back ? '' : kind === 'heading' ? '## ' : kind === 'list' ? '- ' : `${++n}. `);
    const put = lines.map((line) => ((lines.length > 1 && line.trim() === '') || numberOf(line) > 0 ? line : first() + line.replace(START, ''))).join('\n');
    const more = kind === 'steps' && !back ? onward(text, to, n) : '';
    const change = { from, to: to + more.length, put: put + more, start: from, end: from + put.length };
    if (lines.length > 1) return change;
    const by = (at: number): number => from + Math.max(START.exec(put)?.[0].length ?? 0, at - from + put.length - (to - from));
    return { ...change, start: by(start), end: by(end) };
};

export const wrapped = (text: string, start: number, end: number, kind: 'strong' | 'code' | 'link'): Change => {
    const [open, close] = AROUND[kind];
    const lines = text.slice(...linesAt(text, start, end)).split('\n');
    if (lines.every((line) => numberOf(line) > 0)) return { from: start, to: start, put: '', start, end };
    const span = spanAt(text, start, end, kind);
    if (span !== null) {
        const by = (at: number): number => span.from + Math.min(span.inner.length, Math.max(0, at - span.from - open.length));
        return { from: span.from, to: span.to, put: span.inner, start: by(start), end: by(end) };
    }
    const word = kind === 'link' ? /\S/ : /[\p{L}\p{N}]/u;
    let [from, to] = [start, end];
    if (from === to) {
        while (from > 0 && word.test(text[from - 1] ?? '')) from--;
        while (to < text.length && word.test(text[to] ?? '')) to++;
    }
    const chosen = text.slice(from, to);
    const parts = chosen.split('\n').map((line, i) => {
        if (numberOf(lines[i] ?? '') > 0) return { first: line, inner: '', after: '' };
        const before = /^\s*/.exec(line)?.[0] ?? '';
        const first = before + (START.exec(line.slice(before.length))?.[0] ?? '');
        const inner = line.slice(first.length).trimEnd();
        return { first, inner, after: line.slice(first.length + inner.length) };
    });
    const isIn = (inner: string): boolean => inner.length > open.length && inner.startsWith(open) && inner.endsWith(close);
    const back = parts.length > 1 && parts.every(({ inner }) => inner === '' || isIn(inner));
    const made = parts.map(({ first, inner, after }) => {
        if (inner === '' && chosen !== '') return first + after;
        const bare = kind === 'link' ? inner.replace(/^\w+:\/\//, '') : inner.replaceAll(open, '');
        const address = kind !== 'link' || inner === '' || /^[^\s.]+\.\S+$/.test(bare);
        return first + (back ? bare : address ? open + bare + close : `${inner} ${open}`) + after;
    });
    const put = made.join('\n');
    if (parts.length > 1) return { from, to, put, start: from, end: from + put.length };
    const [{ first, inner, after } = { first: '', inner: '', after: '' }] = parts;
    const at = from + put.indexOf(open, first.length) + open.length;
    const until = from + put.length - after.length - close.length;
    const cursor = start === end && inner !== '' && at < until ? Math.min(until, start + open.length) : null;
    return { from, to, put, start: cursor ?? at, end: cursor ?? until };
};

export const entered = (text: string, start: number, end: number): Change | null => {
    const [from, to] = linesAt(text, start, start);
    const line = text.slice(from, to);
    const [first, step] = START.exec(line) ?? [''];
    if (first === '' || first.startsWith('#') || start < from + first.length) return null;
    if (line === first && start === end) return { from, to, put: '', start: from, end: from };
    const next = step === undefined ? '\n- ' : `\n${Number(step) + 1}. `;
    const until = linesAt(text, end, end)[1];
    const more = step === undefined ? '' : onward(text, until, Number(step) + 1);
    const at = start + next.length;
    return more === '' ? { from: start, to: end, put: next, start: at, end: at } : { from: start, to: until + more.length, put: next + text.slice(end, until) + more, start: at, end: at };
};

export const placed = (text: string, at: number, numbers: readonly number[]): Change => {
    const [from, to] = linesAt(text, at, at);
    const names = numbers.map((n) => `[picture ${n}]`).join('\n');
    const before = at === from || text.slice(from, to).trim() === '';
    const ends = !before && text[to] === '\n';
    const [first, put] = before ? [from, `${names}\n`] : [to, `\n${names}${ends ? '' : '\n'}`];
    const cursor = first + put.length + Number(ends);
    return { from: first, to: first, put, start: cursor, end: cursor };
};
const lineOf = (text: string, n: number): number => text.split('\n').findIndex((line) => numberOf(line) === n);
export const takenOut = (text: string, n: number): Change => {
    const lines = text.split('\n');
    const at = lineOf(text, n);
    const from = lines.slice(0, at).reduce((sum, line) => sum + line.length + 1, 0);
    const isEmpty = (line: string | undefined): boolean => line === undefined || line.trim() === '';
    let to = from + (lines[at] ?? '').length + 1;
    if (isEmpty(lines[at - 1]) && at + 1 < lines.length && isEmpty(lines[at + 1])) to += (lines[at + 1] ?? '').length + 1;
    return { from, to: Math.min(text.length, to), put: '', start: from, end: from };
};
export const shifted = (text: string, n: number, by: 1 | -1): Change | null => {
    const lines = text.split('\n');
    const at = lineOf(text, n);
    const plain = (line: string | undefined): boolean => line !== undefined && line.trim() !== '' && kindOf(line) === null && numberOf(line) === 0;
    let near = at + by;
    while (lines[near]?.trim() === '') near += by;
    if (lines[near] === undefined) return null;
    let far = near;
    if (plain(lines[near])) while (plain(lines[far + by])) far += by;
    const [first, last] = [Math.min(at, far), Math.max(at, far)];
    const other = lines.slice(Math.min(near, far), Math.max(near, far) + 1);
    const between = lines.slice(Math.min(at, near) + 1, Math.max(at, near));
    const picture = lines[at] ?? '';
    const put = (by < 0 ? [picture, ...between, ...other] : [...other, ...between, picture]).join('\n');
    const from = lines.slice(0, first).reduce((sum, line) => sum + line.length + 1, 0);
    const cursor = by < 0 ? from + picture.length : from + put.length;
    return { from, to: from + lines.slice(first, last + 1).join('\n').length, put, start: cursor, end: cursor };
};
