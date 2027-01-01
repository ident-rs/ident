import { piecesOf } from './prose.ts';
import type { Block, Piece } from './prose.ts';

const SIGNS = { text: '', a: '', strong: '**', code: '`' } as const;
// a space before such a line of a paragraph keeps it from being read as another block
const OTHERWISE = /^(?=(?:##|-|\d{1,3}\.) +\S|!\[.*\]\(picture:[\w-]{22}\)\s*$)/;
/** A step has no more than three digits. */
export const LAST = 999;

/** Pieces with their signs, and where the text of each begins in that. Neighbours of one kind stand in one pair of signs. */
const signed = (pieces: readonly Piece[]): { text: string; starts: number[] } => {
    let [text, sign] = ['', ''];
    const starts = pieces.map((piece) => {
        if (SIGNS[piece.kind] !== sign) [text, sign] = [text + sign + SIGNS[piece.kind], SIGNS[piece.kind]];
        text += piece.text;
        return text.length - piece.text.length;
    });
    return { text: text + sign, starts };
};

const shapeOf = (pieces: readonly Piece[]): string => pieces.map(({ kind, text }) => text.replace(/[^\n]/g, (letter) => `${letter}${SIGNS[kind].charAt(0)}\0`)).join('');
const isRead = (pieces: readonly Piece[]): boolean => shapeOf(piecesOf(signed(pieces).text)) === shapeOf(pieces);
/** A new line looks the same inside a pair of signs and outside, but next to a sign that is only a letter one of the two reads otherwise. */
const settled = (pieces: readonly Piece[]): readonly Piece[] => {
    const turned = (all: readonly Piece[], n: number, kind: Piece['kind'] | undefined): Piece[] => all.map((one, i) => (i === n && kind !== undefined ? { ...one, kind } : one));
    const first = pieces.map((one, n) => (one.text === '\n' && pieces[n - 1]?.kind === pieces[n + 1]?.kind && pieces[n - 1]?.text !== '\n' && pieces[n + 1]?.text !== '\n' ? { ...one, kind: pieces[n - 1]?.kind ?? one.kind } : one));
    if (isRead(first)) return first;
    const breaks = first.flatMap(({ text }, n) => (text === '\n' && (/[*`]$/.test(first[n - 1]?.text ?? '') || /^[*`]/.test(first[n + 1]?.text ?? '')) ? [n] : []));
    for (const n of breaks) for (const kind of ['text', pieces[n + 1]?.kind, pieces[n - 1]?.kind] as const) if (isRead(turned(first, n, kind))) return turned(first, n, kind);
    return first;
};
/** What readers would see instead of these pieces, each with the place where its text begins in `text`, which is what is stored. It is null where they see the same. */
export const misread = (pieces: readonly Piece[]): { text: string; starts: number[]; read: { piece: Piece; at: number }[] } | null => {
    if (isRead(settled(pieces))) return null;
    const { text, starts } = signed(pieces);
    let end = 0;
    const read = piecesOf(text).map((piece) => {
        const at = end + SIGNS[piece.kind].length;
        end = at + piece.text.length + SIGNS[piece.kind].length;
        return { piece, at };
    });
    return { text, starts, read };
};
/** One block of pieces as it is stored. */
export const lineOf = (pieces: readonly Piece[]): string => signed(settled(pieces)).text;

const paragraph = (text: string): string => text.split(/\n(?:[^\S\n]*\n)+/).map((part) => part.split('\n').filter((line) => line.trim() !== '').map((line) => line.replace(OTHERWISE, ' ')).join('\n')).filter((part) => part !== '').join('\n\n');
/** The text that script/prose.ts reads as these blocks. */
export const written = (blocks: readonly Block[]): string =>
    blocks.map((block) => {
        if (block.kind === 'img') return `![${block.says}](picture:${block.id})`;
        const { kind, start, items } = block;
        const lines = items.map(lineOf);
        if (kind === 'p') return paragraph(lines.join('\n'));
        const mark = (n: number): string => (kind === 'h2' ? '##' : kind === 'ul' ? '-' : `${Math.min(start + n, LAST)}.`);
        return lines.map((line) => line.trimStart()).filter((line) => line !== '').map((line, n) => `${mark(n)} ${line}`).join('\n');
    }).filter((text) => text !== '').join('\n\n');
