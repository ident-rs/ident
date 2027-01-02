/** @jsxImportSource react */
import { useState } from 'react';
import type { ReactNode } from 'react';
import { blocksOf, piecesOf } from '../script/prose.ts';
import type { Heading, Picture, Piece } from '../script/prose.ts';
import { Button } from './button.tsx';
import { Whole } from './dialog.tsx';

const Pieces = ({ all, links = true }: { all: readonly Piece[]; links?: boolean }) =>
    all.map(({ kind, text }, n) => (kind === 'strong' ? <strong key={n}>{text}</strong> : kind === 'code' ? <code key={n}>{text}</code> : kind === 'a' && links ? <a key={n} href={text}>{text}</a> : text));

/** An address in it stays text, since a line may stand in a link or be covered by one. */
export const Description = ({ text }: { text: string }) => <Pieces all={piecesOf(text)} links={false} />;

/** Opens over the whole page at a press. */
const Shown = ({ says, picture: { at, width, height } }: { says: string; picture: Picture }) => {
    const [large, enlarge] = useState(false);
    const image = <img loading="lazy" alt={says} width={width} height={height} src={at} />;
    return <><Button look="picture" opens about={says === '' ? 'Enlarge picture' : '(enlarge)'} does={() => enlarge(true)}>{image}</Button>{large && <Whole title={says || 'Picture'} close={() => enlarge(false)}>{image}</Whole>}</>;
};

/** What the marks of a text say. Its text is only ever text, never markup, and only those of its pictures show that are in `pictures`. */
export const blocks = (text: string, heading: Heading, pictures: Readonly<Record<string, Picture>> = {}): ReactNode[] =>
    blocksOf(text).map((of, n) => {
        if (of.kind === 'img') {
            const picture = pictures[of.id];
            return picture === undefined ? <p key={n} className="note">{of.says}</p> : <Shown key={n} says={of.says} picture={picture} />;
        }
        const { kind, start, items } = of;
        const Tag = kind === 'h2' ? heading : kind;
        const own = items.map((line, i) => (kind === 'ul' || kind === 'ol' ? <li key={i}><Pieces all={line} /></li> : <Pieces key={i} all={line} />));
        return <Tag key={n} {...(kind === 'ol' && { start })}>{own}</Tag>;
    });

/** A text with its marks, as its readers see it. It has no pictures. */
export const Prose = ({ text, heading = 'h4' }: { text: string; heading?: Heading }) => <div className="said">{blocks(text, heading)}</div>;
