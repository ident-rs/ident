/** @jsxImportSource react */
import { useLayoutEffect, useRef } from 'react';
import { prose } from '../script/prose.ts';

/** A text with its marks, as its readers see it. It has no pictures. */
export const Prose = ({ text }: { text: string }) => {
    const place = useRef<HTMLDivElement>(null);
    useLayoutEffect(() => place.current?.replaceChildren(...prose(text, {}, 'h4')), [text]);
    return <div className="said" ref={place} />;
};
