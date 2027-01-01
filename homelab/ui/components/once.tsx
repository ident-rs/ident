/** @jsxImportSource react */
import { useEffect, useState } from 'react';
import { symbolOf, tracedOf } from '../script/qr.ts';
import type { Told } from '../script/told.ts';
import { sheetOf } from '../script/when.ts';
import { Button, Choice, Send } from './button.tsx';
import { Dialog } from './dialog.tsx';
import { Field, Form, useLeft } from './field.tsx';
import { Link } from './link.tsx';
import { Here } from './said.tsx';

// what is shown only once: a page holds it as long as its part is in sight, and nowhere else

/** Dark on light in every scheme, or a camera does not read it. */
const Code = ({ label, text }: { label: string; text: string }) => {
    const rows = text === '' ? null : symbolOf(text);
    if (rows === null) return null;
    const { size, width, path } = tracedOf(rows);
    return <div className="qr" role="img" aria-label={label}><svg viewBox={`0 0 ${size} ${size}`} width={width} aria-hidden="true"><path d={path} /></svg></div>;
};

/** The key of an authenticator app, and the code that says it is there. */
export const Key = ({ secret: { key, uri }, told, busy, wrong, keeps, copy, send, no }: { secret: { key: string; uri: string }; told: Told | null; busy: boolean; wrong: boolean; keeps: boolean; copy: () => void; send: (code: string) => void; no: () => void }) => {
    const [code, type] = useState('');
    useEffect(() => { if (!keeps) type(''); }, [told]);
    useLeft(() => type(''));
    return (
        <Dialog held title="Add this key to your authenticator app" close={no}>
            <Form send={() => send(code)}>
                <Here told={told} />
                <p>If the app is on another device, scan the QR code with it. You see the key only now. The app then shows a new code every 30 seconds.</p>
                <div className="ways">
                    <Code label="QR code of the key" text={uri} />
                    <p className="shown-once">{key}</p>
                    <p>{uri !== '' && <Link button="plain" to={uri}>Open in an app on this device</Link>}</p>
                    <p className="tools"><Button busy={busy} does={copy}>Copy the key</Button></p>
                </div>
                <Field label="Code from the app" kind="code" rule="Six digits." wrong={wrong ? 'Six digits.' : ''} value={code} type={type} />
                <Choice><Button busy={busy} does={no}>Cancel</Button><Send busy={busy}>Finish</Send></Choice>
            </Form>
        </Dialog>
    );
};

/** A link that signs somebody in on another device. Whoever sees it can use it. */
export const Handed = ({ link, told, busy, copy, done, no }: { link: string; told: Told | null; busy: boolean; copy: (address: string) => void; done: () => void; no: () => void }) => {
    const address = link === '' ? '' : new URL(link, location.href).href;
    return (
        <Dialog held title="Open this on your other device" close={no}>
            <Here told={told} />
            <p>Scan the code with its camera, or send yourself the link. Then make a passkey there, within 15 minutes. It works once, and a new one ends this one.</p>
            <p><strong>Show it to nobody.</strong> Whoever opens it first can sign in as you.</p>
            <Code label="QR code of the link" text={address} />
            <p className="shown-once">{address}</p>
            <div className="choice tools"><Button busy={busy} does={() => copy(address)}>Copy the link</Button><Button look="main" busy={busy} does={done}>Done</Button></div>
        </Dialog>
    );
};

/** Recovery codes, which can be copied or printed. The browser asks before it drops them with the page. */
export const Codes = ({ codes, username, told, busy, copy, kept }: { codes: readonly string[]; username: string; told: Told | null; busy: boolean; copy: (text: string) => void; kept: () => void }) => {
    const sheet = sheetOf(location.href, username);
    const any = codes.length > 0;
    useEffect(() => {
        if (!any) return undefined;
        const ask = (event: BeforeUnloadEvent): void => event.preventDefault();
        addEventListener('beforeunload', ask);
        return () => removeEventListener('beforeunload', ask);
    }, [any]);
    return (
        <Dialog held title="Keep your recovery codes">
            <Here told={told} />
            <p>If you lose your device, one of these lets you back in. <span className="screen">You see them only now.</span></p>
            <p className="sheet-head">{sheet.map((one) => <span key={one}>{one}</span>)}</p>
            <ol className="shown-once">{codes.map((one) => <li key={one}>{one}</li>)}</ol>
            <div className="choice tools"><Button busy={busy} does={() => copy([...sheet, ...codes].join('\n'))}>Copy</Button><Button busy={busy} does={() => print()}>Print</Button></div>
            <div className="choice tools"><Button look="main" busy={busy} does={kept}>I have kept them</Button></div>
        </Dialog>
    );
};
