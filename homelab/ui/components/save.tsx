/** @jsxImportSource react */
import { useEffect } from 'react';
import { Button, Choice, Send } from './button.tsx';
import { Question } from './dialog.tsx';
import { headed, useHeaded } from './frame.tsx';

/** The bar at the foot of a form, there as long as something is not saved. `why` says what follows. */
export const Save = ({ on, why, word = 'Save', busy, undo }: { on: boolean; why: string; word?: string; busy: boolean; undo?: () => void }) => {
    useHeaded(on);
    return (
        <div className={on ? 'save' : 'save off'}>
            <p aria-live="polite">{on && ['Not saved.', why].filter(Boolean).join(' ')}</p>
            {on && undo !== undefined && <Button busy={busy} does={() => { undo(); headed(); }}>Undo</Button>}
            {on && <Send busy={busy}>{word}</Send>}
        </div>
    );
};

/** Puts away a secret that is shown once; the heading takes the focus, since the button goes too. */
export const Entered = ({ does }: { does: () => void }) => <Choice><Button look="main" does={() => { does(); headed(); }}>I have entered the secret</Button></Choice>;

const LEAVE = {
    typed: { title: 'Leave without saving?', says: 'What you changed here is lost.' },
    secret: { title: 'Leave without the secret?', says: 'It is not shown again.' },
    link: { title: 'Leave without the link?', says: 'It is not shown again. You can make a new one.' },
} as const;
/** Asks before something typed, a secret or a link is lost: on the way to another place of the page, and by the browser on the way out of it. */
export const Leave = ({ holds, asked, stay, go }: { holds: keyof typeof LEAVE | null; asked: boolean; stay: () => void; go: () => void }) => {
    useEffect(() => {
        if (holds === null) return undefined;
        const ask = (event: BeforeUnloadEvent): void => event.preventDefault();
        addEventListener('beforeunload', ask);
        return () => removeEventListener('beforeunload', ask);
    }, [holds]);
    if (!asked) return null;
    const { title, says } = LEAVE[holds ?? 'typed'];
    return <Question title={title} act="Leave" no="Stay" does={go} close={stay}><p>{says}</p></Question>;
};
