/** @jsxImportSource react */
import { AlertDialog } from '@base-ui/react/alert-dialog';
import { Dialog as Base } from '@base-ui/react/dialog';
import { useEffect, useRef } from 'react';
import type { ReactNode } from 'react';
import { asking } from '../script/asking.ts';
import { Button, Choice } from './button.tsx';

/** Where focus goes once a closed dialog's opener is no longer in the page: its own section heading if still shown, else search, resting target or main. */
export const restoredFrom = (section: Element | null): HTMLElement | null => {
    const heading = section?.isConnected ? section.querySelector<HTMLElement>('h2[tabindex="-1"]') : null;
    return heading ?? document.querySelector<HTMLElement>('.all input[type="search"], [data-rests]') ?? document.getElementById('main');
};

let shut: (() => void) | null = null;
const entry = asking(() => shut?.());
/** The browser's Back closes what is open, as Escape does, and the focus goes back to where it was. Without `close` it has no entry for Back. */
const useTurn = (open: boolean, close: (() => void) | undefined): void => {
    const now = useRef(close);
    now.current = close;
    useEffect(() => {
        if (!open) return undefined;
        const own = (): void => now.current?.();
        const opener = document.activeElement;
        const section = opener instanceof HTMLElement ? opener.closest('section') : null;
        shut = own;
        if (close !== undefined) entry(true);
        return () => {
            // before what the page does next, which may know a better place
            if (opener instanceof HTMLElement && opener.isConnected) opener.focus();
            if (shut !== own) return;
            shut = null;
            // the act may have taken the opener away
            setTimeout(() => {
                if (shut !== null || document.activeElement !== document.body) return;
                restoredFrom(section)?.focus();
            });
            // one that opens in the place of another takes over its entry
            queueMicrotask(() => { if (shut === null) entry(false); });
        };
    }, [open]);
};

/** A form or a text over the page. A click beside it does nothing, since that would lose what is typed. One that is `held` shows what is never shown again: Escape does not close it, its heading takes the focus, and without `close` only what it holds does. */
export const Dialog = ({ title, open = true, held = false, close, children }: { title: ReactNode; open?: boolean; held?: boolean; close?: () => void; children: ReactNode }) => {
    const name = useRef<HTMLHeadingElement>(null);
    useTurn(open, close);
    return (
        <Base.Root open={open} onOpenChange={(to) => { if (!to && !held) close?.(); }} disablePointerDismissal>
            <Base.Portal>
                <Base.Backdrop className="veil" />
                <Base.Popup className="ask" initialFocus={held ? name : true} finalFocus={false}><Base.Title ref={name} tabIndex={held ? -1 : undefined}>{title}</Base.Title>{children}</Base.Popup>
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

/** A picture over the whole page, which a press anywhere closes. */
export const Whole = ({ title, close, children }: { title: string; close: () => void; children: ReactNode }) => {
    useTurn(true, close);
    return (
        <Base.Root open onOpenChange={(to) => { if (!to) close(); }}>
            <Base.Portal><Base.Popup className="enlarged" aria-label={title} finalFocus={false} onClick={close}><Button does={close}>Close</Button><div>{children}</div></Base.Popup></Base.Portal>
        </Base.Root>
    );
};

/** Asks before something is done. Only the button `act` does it, which is red unless the `look` is another. */
export const Question = ({ title, act, no = 'Cancel', look = 'away', busy = false, does, close, children }: { title: ReactNode; act: string; no?: string; look?: 'away' | 'main'; busy?: boolean; does: () => void; close: () => void; children: ReactNode }) => {
    const name = useRef<HTMLHeadingElement>(null);
    useTurn(true, close);
    return (
        <AlertDialog.Root open onOpenChange={(to) => { if (!to) close(); }}>
            <AlertDialog.Portal>
                <AlertDialog.Backdrop className="veil" />
                <AlertDialog.Popup className="ask" initialFocus={name} finalFocus={false}>
                    <AlertDialog.Title ref={name} tabIndex={-1}>{title}</AlertDialog.Title>
                    <AlertDialog.Description render={<div />}>{children}</AlertDialog.Description>
                    <Choice><Button busy={busy} does={close}>{no}</Button><Button look={look} busy={busy} does={does}>{act}</Button></Choice>
                </AlertDialog.Popup>
            </AlertDialog.Portal>
        </AlertDialog.Root>
    );
};
