/** @jsxImportSource react */
import { useEffect, useRef } from 'react';
import type { ReactNode } from 'react';
import type { Fields, Saying } from '../script/saying.ts';
import type { Told } from '../script/told.ts';
import { Link } from './link.tsx';

/** The log of the host has the same. */
const Reference = ({ of }: { of: string | undefined }) => of !== undefined && <p>Reference: <strong>{of}</strong></p>;
/** What is said, with the way on and the reference that the log of the host has too. */
export const Words = ({ of: { text, link, reference } }: { of: Told }) => (
    <>
        <p>{text}{link !== undefined && <> <Link to={link.to}>{link.name}</Link></>}</p>
        <Reference of={reference} />
    </>
);

/** What is said in something that lies over the page, where the focus stays. */
export const Here = ({ told }: { told: Told | null }) => <div className="note" aria-live="polite" data-late={told?.is === 'working' || undefined}>{told !== null && <Words of={told} />}</div>;

/** The name of the service, which the host writes into the page. A script takes it from there. */
const NAME = 'document' in globalThis ? document.querySelector('[data-service]')?.textContent : undefined;
export const Service = () => <strong data-service="">{NAME ?? 'this service'}</strong>;

type Made = (fields: Fields) => ReactNode;
/** The words of a screen for its states, where one has any. Some are made of the fields of the state. */
export type Saids<S extends string> = Partial<Record<S, ReactNode | Made>>;
const isMade = (word: ReactNode | Made): word is Made => typeof word === 'function';
/** What a page without a bar says, above everything that it holds. What went wrong takes the focus, and one of `refers` shows the reference, if an answer came. */
export const Says = <S extends string>({ said, words, refers = ['failed' as S] }: { said: Saying<S>; words: Saids<S>; refers?: readonly S[] }) => {
    const alert = useRef<HTMLDivElement>(null);
    const { state, is, fields } = said;
    useEffect(() => {
        if (is === 'wrong') alert.current?.focus();
        else alert.current?.blur();
    }, [said]);
    const word = words[state];
    const text: ReactNode = isMade(word) ? word(fields) : word as ReactNode;
    return (
        <>
            <p id="status" role="status" data-late={is === 'working' || undefined}>{(is === 'done' || is === 'working') && text}</p>
            <div id="alert" role="alert" tabIndex={-1} ref={alert}>{is === 'wrong' && <><p>{text}</p>{refers.includes(state) && <Reference of={fields['reference']} />}</>}</div>
        </>
    );
};
/** Said beside the matter, where there is room for it. */
export const Aside = ({ children }: { children: string }) => <p className="far">{children}</p>;
