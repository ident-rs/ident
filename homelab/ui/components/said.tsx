/** @jsxImportSource react */
import { Toast } from '@base-ui/react/toast';
import { useEffect, useRef } from 'react';
import type { ReactNode } from 'react';
import type { Said as What, Told } from '../script/told.ts';
import { Link } from './link.tsx';

/** What is said, with the way on and the reference that the log of the host has too. */
export const Words = ({ of: { text, link, reference } }: { of: Told }) => (
    <>
        <p>{text}{link !== undefined && <> <Link to={link.to}>{link.name}</Link></>}</p>
        {reference !== undefined && <p>Reference: <strong>{reference}</strong></p>}
    </>
);

/** One that is `bare` has no button and stays until the next act. What went wrong `takes` the focus there. */
type More = { bare: true; takes: boolean };
const One = ({ one }: { one: Toast.Root.ToastObject<More> }) => {
    const place = useRef<HTMLDivElement>(null);
    const { bare = false, takes = false } = one.data ?? {};
    useEffect(() => { if (takes) place.current?.focus(); }, []);
    return (
        <Toast.Root ref={place} toast={one} swipeDirection={[]} className={bare ? 'told bare' : 'told'} {...(bare && { role: one.type === 'wrong' ? 'alert' : 'status', tabIndex: -1 })}>
            <Toast.Content><Toast.Title render={bare ? <div /> : <p />} />{!bare && <><Toast.Action className="plain" />{one.type !== 'working' && <Toast.Close className="quiet">Close</Toast.Close>}</>}</Toast.Content>
        </Toast.Root>
    );
};
const All = () => Toast.useToastManager<More>().toasts.map((one) => <One key={one.id} one={one} />);

/** Where what was done is said, beside the title of the page, until the next act. */
export const Telling = ({ children }: { children: ReactNode }) => (
    <Toast.Provider timeout={0} limit={1}>
        {children}
        <Toast.Viewport className="telling" aria-label="Messages"><All /></Toast.Viewport>
    </Toast.Provider>
);
export const Said = ({ said, again }: { said: What | null; again: () => void }) => {
    const { add, close } = Toast.useToastManager();
    useEffect(() => {
        if (said === null) return undefined;
        const id = add({ title: said.text, type: said.is, priority: said.is === 'wrong' ? 'high' : 'low', ...(said.again && { actionProps: { children: 'Read again', onClick: again } }) });
        return () => close(id);
    }, [said]);
    return null;
};
/** The same on a page that a person has of their own. What went wrong takes the focus, unless a `field` that is wrong has it. */
export const Tell = ({ told, field = false }: { told: Told | null; field?: boolean }) => {
    const { add, close } = Toast.useToastManager<More>();
    useEffect(() => {
        if (told === null) return undefined;
        const id = add({ title: <Words of={told} />, type: told.is, data: { bare: true, takes: told.is === 'wrong' && !field } });
        return () => close(id);
    }, [told]);
    return null;
};
/** The same in what lies over the page, where the focus stays. */
export const Here = ({ told }: { told: Told | null }) => <div className="note" aria-live="polite" data-late={told?.is === 'working' || undefined}>{told !== null && <Words of={told} />}</div>;
