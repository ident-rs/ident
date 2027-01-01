/** @jsxImportSource react */
import { AlertDialog } from '@base-ui/react/alert-dialog';
import { Dialog as Base } from '@base-ui/react/dialog';
import { useEffect, useRef } from 'react';
import type { ReactNode } from 'react';
import { asking } from '../script/asking.ts';
import { Button, Choice } from './button.tsx';

let shut: (() => void) | null = null;
const entry = asking(() => shut?.());
/** The browser's Back closes what is open, as Escape does, and the focus goes back to where it was. */
const useTurn = (open: boolean, close: () => void): void => {
    const now = useRef(close);
    now.current = close;
    useEffect(() => {
        if (!open) return undefined;
        const own = (): void => now.current();
        const opener = document.activeElement;
        shut = own;
        entry(true);
        return () => {
            // before what the page does next, which may know a better place
            if (opener instanceof HTMLElement && opener.isConnected) opener.focus();
            if (shut !== own) return;
            shut = null;
            // the act may have taken the opener away
            setTimeout(() => { if (shut === null && document.activeElement === document.body) (document.querySelector<HTMLElement>('.all input[type="search"]') ?? document.getElementById('main'))?.focus(); });
            // one that opens in the place of another takes over its entry
            queueMicrotask(() => { if (shut === null) entry(false); });
        };
    }, [open]);
};

/** A form or a text over the page. A click beside it does nothing, since that would lose what is typed. */
export const Dialog = ({ title, open = true, close, children }: { title: string; open?: boolean; close: () => void; children: ReactNode }) => {
    useTurn(open, close);
    return (
        <Base.Root open={open} onOpenChange={(to) => { if (!to) close(); }} disablePointerDismissal>
            <Base.Portal>
                <Base.Backdrop className="veil" />
                <Base.Popup className="ask" finalFocus={false}><Base.Title>{title}</Base.Title>{children}</Base.Popup>
            </Base.Portal>
        </Base.Root>
    );
};

/** Something of the page with more room. Nothing is lost by closing it, however that is done, and `until` says what is still to do then. What it holds takes the focus. */
export const Large = ({ title, until, close, children }: { title: string; until: string; close: () => void; children: ReactNode }) => {
    useTurn(true, close);
    return (
        <Base.Root open onOpenChange={(to) => { if (!to) close(); }} disablePointerDismissal>
            <Base.Portal>
                <Base.Backdrop className="veil" />
                <Base.Popup className="ask large" initialFocus={false} finalFocus={false}>
                    <div className="line"><Base.Title>{title}</Base.Title><Button look="main" does={close}>Done</Button></div>
                    {children}
                    <p className="note">Done returns to the form. {until}</p>
                </Base.Popup>
            </Base.Portal>
        </Base.Root>
    );
};

/** Asks before something that cannot be undone. Only the button `act` does it. */
export const Question = ({ title, act, no = 'Cancel', does, close, children }: { title: string; act: string; no?: string; does: () => void; close: () => void; children: ReactNode }) => {
    const name = useRef<HTMLHeadingElement>(null);
    useTurn(true, close);
    return (
        <AlertDialog.Root open onOpenChange={(to) => { if (!to) close(); }}>
            <AlertDialog.Portal>
                <AlertDialog.Backdrop className="veil" />
                <AlertDialog.Popup className="ask" initialFocus={name} finalFocus={false}>
                    <AlertDialog.Title ref={name} tabIndex={-1}>{title}</AlertDialog.Title>
                    <AlertDialog.Description render={<div />}>{children}</AlertDialog.Description>
                    <Choice><Button does={close}>{no}</Button><Button look="away" does={does}>{act}</Button></Choice>
                </AlertDialog.Popup>
            </AlertDialog.Portal>
        </AlertDialog.Root>
    );
};
