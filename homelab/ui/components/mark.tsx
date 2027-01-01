/** @jsxImportSource react */
import { useLayoutEffect, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import type { Picture } from '../script/prose.ts';

const initials = (name: string): string => name.split(/\s+/).filter(Boolean).slice(0, 2).map((word) => [...word][0]).join('').toUpperCase();

/** A logo, or as long as it is not there the first letters of the name. */
export const Mark = ({ name, at = '', round = false }: { name: string; at?: string; round?: boolean }) => {
    const image = useRef<HTMLImageElement>(null);
    const [known, tell] = useState({ at: '', here: false });
    const here = known.at === at && known.here;
    const lost = known.at === at && !known.here;
    useLayoutEffect(() => { if (image.current?.complete === true && image.current.naturalWidth > 0) tell({ at, here: true }); }, [at]);
    return (
        <span className={['mark', !round && 'logo', !lost && 'drawn'].filter(Boolean).join(' ')} aria-hidden="true">
            {!here && initials(name)}
            {!lost && <img key={at} ref={image} alt="" decoding="sync" hidden={!here} src={at} onLoad={() => tell({ at, here: true })} onError={() => tell({ at, here: false })} />}
        </span>
    );
};
export const Marked = ({ name, at, children }: { name: string; at: string; children: ReactNode }) => <div className="named"><Mark name={name} at={at} /><div>{children}</div></div>;
/** The picture across the top of a guide, whose size is known before it loads. One that does not load is left out. */
export const Across = ({ banner: { at, width, height } }: { banner: Picture }) => {
    const image = useRef<HTMLImageElement>(null);
    const [lost, lose] = useState('');
    useLayoutEffect(() => image.current?.style.setProperty('--ratio', `${width / height}`), [width, height, lost]);
    return lost === at ? null : <div className="banner-look"><img key={at} ref={image} alt="" width={width} height={height} src={at} onError={() => lose(at)} /></div>;
};
