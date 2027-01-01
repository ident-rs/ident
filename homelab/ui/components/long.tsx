/** @jsxImportSource react */
import { useEffect, useRef, useState } from 'react';
import type { Heading } from '../script/prose.ts';
import { Button } from './button.tsx';
import { blocks } from './prose.tsx';

/** A text that shows its beginning, and all of it at a press or once it is scrolled. `name` says which of several it is. */
export const Long = ({ text, name, heading }: { text: string; name: string; heading: Heading }) => {
    const place = useRef<HTMLDivElement>(null);
    const [open, turn] = useState(false);
    const [cut, know] = useState(false);
    const shown = blocks(text, heading);
    const any = shown.length > 0;
    useEffect(() => {
        const box = place.current;
        if (box === null) return undefined;
        const seen = new ResizeObserver(() => know(box.scrollHeight > box.clientHeight + 1));
        seen.observe(box);
        return () => seen.disconnect();
    }, [any]);
    const less = (): void => {
        const box = place.current;
        turn(false);
        // or its button would go until the size is measured again
        know(true);
        if (box === null) return;
        // the browser keeps where the text was scrolled to
        box.scrollTop = 0;
        setTimeout(() => box.scrollIntoView({ block: 'nearest' }));
    };
    if (!any) return null;
    return (
        <>
            <div className={['text', open && 'open', cut && 'cut'].filter(Boolean).join(' ')} ref={place} onScroll={({ currentTarget }) => { if (currentTarget.scrollTop > 0) turn(true); }}>{shown}</div>
            {(cut || open) && <Button look="quiet" unfolds={open} does={() => (open ? less() : turn(true))}>{open ? 'Less' : 'More'}<span className="unseen">, {name}</span></Button>}
        </>
    );
};
