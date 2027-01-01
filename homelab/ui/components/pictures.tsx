/** @jsxImportSource react */
import { useEffect, useLayoutEffect, useRef } from 'react';
import type { ReactNode } from 'react';
import { drawn } from '../script/logo.ts';
import type { Drawn } from '../script/logo.ts';
import { badge, pictured } from '../script/picture.ts';
import type { Made } from '../script/picture.ts';
import type { Picture } from '../script/prose.ts';
import { across, dropping, marked } from '../script/say.ts';
import { Choice } from './button.tsx';
import { Choose, Wrong } from './field.tsx';

/** A logo, or else the first letters of the name. */
export const Mark = ({ name, at = '', round = false }: { name: string; at?: string; round?: boolean }) => {
    const place = useRef<HTMLSpanElement>(null);
    useLayoutEffect(() => marked(place.current, name, at), [name, at]);
    return <span className={round ? 'mark' : 'mark logo'} aria-hidden="true" ref={place} />;
};
export const Marked = ({ name, at, children }: { name: string; at: string; children: ReactNode }) => <div className="named"><Mark name={name} at={at} /><div>{children}</div></div>;
/** In the width that the home page gives it. */
const Across = ({ banner }: { banner: Picture }) => {
    const place = useRef<HTMLDivElement>(null);
    useLayoutEffect(() => { if (place.current !== null) across(place.current, banner); }, [banner.at]);
    return <div className="banner-look" ref={place} />;
};
/** A file can be dropped on it too. */
const Drops = ({ take, children }: { take: (file: File) => void; children: ReactNode }) => {
    const place = useRef<HTMLDivElement>(null);
    const now = useRef(take);
    now.current = take;
    useEffect(() => { if (place.current !== null) dropping(place.current, ([file]) => { if (file !== undefined) now.current(file); }); }, []);
    return <div className="drops" ref={place}>{children}</div>;
};

/** The logo of a service on both grounds. What is `chosen` is sent with the next save, and can be taken back until then. */
export const Logo = ({ name, at, chosen, choose, cancel, remove }: { name: string; at: string; chosen: boolean; choose: (drawing: Promise<Drawn | null>) => void; cancel: () => void; remove: () => void }) => {
    const take = (file: File): void => choose(drawn(file));
    return (
        <Drops take={take}>
            <section className="box brand" aria-label="Logo">
                <div>
                    <h3>Logo</h3>
                    <div className="grounds" aria-hidden="true">{['light', 'dark'].map((one) => <span key={one}><Mark name={name} at={at} /></span>)}</div>
                    <Choice>
                        <Choose about="a logo" label="Picture for the logo" take={take} back={chosen ? { word: 'Cancel', about: 'the change of the logo', does: cancel, look: 'plain' } : at !== '' ? { word: 'Remove', about: 'the logo', does: remove } : null}>Choose</Choose>
                    </Choice>
                </div>
            </section>
        </Drops>
    );
};
/** The picture across the top of a guide. It is `missing` where it is named and not to be had. */
export const Banner = ({ banner, missing, note, choose, remove }: { banner: Picture | null; missing: string; note: string; choose: (drawing: Promise<Made | null>) => void; remove: () => void }) => {
    const take = (file: File): void => choose(pictured(file));
    return (
        <Drops take={take}>
            <div className="line"><div><h3>Banner</h3><small>Four times as wide as high suits it, 1,600 pixels across. A higher one is narrower.</small></div>
                <Choice><Choose about="a banner" label="Picture for the banner" wrong={missing !== ''} take={take} back={banner !== null || missing !== '' ? { word: 'Remove', about: 'the banner', does: remove } : null}>Choose</Choose></Choice></div>
            {banner !== null && <Across banner={banner} />}
            <Wrong says={missing} />
            {note !== '' && <p className="note">{note}</p>}
        </Drops>
    );
};
/** What an app has in the place of the logo of its service. */
export const Badge = ({ name, says, missing, own, choose, remove }: { name: string; says: string; missing: boolean; own: boolean; choose: (drawing: Promise<Made | null>) => void; remove: () => void }) => {
    const take = (file: File): void => choose(badge(file));
    return (
        <Drops take={take}>
            <div className="line">{missing ? <Wrong says={says} /> : says !== '' && <small>{says}</small>}<Choose about={`of ${name}`} label={`Picture for the logo of ${name}`} wrong={missing} take={take} back={own ? { word: 'Remove logo', about: `of ${name}`, does: remove } : null}>Choose logo</Choose></div>
        </Drops>
    );
};
