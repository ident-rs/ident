/** @jsxImportSource react */
import { useEffect, useState } from 'react';
import { supported } from '../script/ceremony.ts';
import type { Me } from '../script/people.ts';
import { TOLD, UNCONFIRMED } from '../script/told.ts';
import type { Told } from '../script/told.ts';
import type { Within } from './box.tsx';
import { Button, Choice, Send } from './button.tsx';
import { Field, Form, Note, useLeft } from './field.tsx';
import { Here } from './words.tsx';

const KEPT: readonly unknown[] = [TOLD.waiting, TOLD.checking, UNCONFIRMED['check']];

/** Asks whoever is signed in to confirm that it is them, when the host wants it for what was pressed. One that is `strict` takes a passkey alone, and `wrong` is the field that has to be typed again. What is typed goes unless the page `keeps` it. */
export const Proof = ({ within: Held, me, says, strict = false, busy = false, wrong, keeps = KEPT.includes(says), prove, no }: { within: Within; me: Pick<Me, 'passkey' | 'pair'>; says: string | Told | null; strict?: boolean; busy?: boolean; wrong?: 'password' | 'code' | undefined; keeps?: boolean; prove: (typed?: { password: string; code: string }) => void; no: () => void }) => {
    const [password, typePassword] = useState('');
    const [code, typeCode] = useState('');
    const drop = (): void => {
        typePassword('');
        typeCode('');
    };
    // what did not work is typed again
    useEffect(() => { if (!keeps) drop(); }, [says, keeps]);
    useLeft(drop);
    const passkey = me.passkey && supported(globalThis.PublicKeyCredential);
    return (
        <Held title="Confirm that it is you" close={no}>
            {typeof says === 'string' ? <Note>{says}</Note> : <Here told={says} />}
            {passkey && <Choice><Button look="main" busy={busy} does={() => prove()}>Use my passkey</Button></Choice>}
            {me.pair && !strict && <Form send={() => prove({ password, code })}>
                <Field label="Password" kind="password" wrong={wrong === 'password'} value={password} type={typePassword} />
                <Field label="Code from your authenticator app" kind="code" wrong={wrong === 'code' ? 'Six digits.' : ''} value={code} type={typeCode} />
                <Choice><Send look={passkey ? 'plain' : 'main'} busy={busy}>Use my password and code</Send></Choice>
            </Form>}
            {!passkey && (strict || !me.pair) && <p>This browser cannot use passkeys. Open this page in another one.</p>}
            <Choice><Button busy={busy} does={no}>Cancel</Button></Choice>
        </Held>
    );
};
