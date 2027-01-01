/** @jsxImportSource react */
import { useEffect, useState } from 'react';
import { supported } from '../script/ceremony.ts';
import type { Me } from '../script/people.ts';
import { TOLD, UNCONFIRMED } from '../script/told.ts';
import { Button, Choice, Send } from './button.tsx';
import { Dialog } from './dialog.tsx';
import { Field, Form, Note } from './field.tsx';

/** Asks whoever is signed in to confirm that it is them, when the host wants it for what was pressed. One that is `strict` takes a passkey alone. */
export const Proof = ({ me, says, strict = false, prove, no }: { me: Me; says: string; strict?: boolean; prove: (typed?: { password: string; code: string }) => void; no: () => void }) => {
    const [password, typePassword] = useState('');
    const [code, typeCode] = useState('');
    // what did not work is typed again
    useEffect(() => {
        if ([TOLD.waiting, TOLD.checking, UNCONFIRMED['check']].includes(says)) return;
        typePassword('');
        typeCode('');
    }, [says]);
    const passkey = me.passkey && supported(globalThis.PublicKeyCredential);
    return (
        <Dialog title="Confirm that it is you" close={no}>
            <Note>{says}</Note>
            {passkey && <Choice><Button look="main" does={() => prove()}>Use my passkey</Button></Choice>}
            {me.pair && !strict && <Form send={() => prove({ password, code })}>
                <Field label="Password" kind="password" value={password} type={typePassword} />
                <Field label="Code from your authenticator app" kind="code" value={code} type={typeCode} />
                <Choice><Send look={passkey ? 'plain' : 'main'}>Use my password and code</Send></Choice>
            </Form>}
            {!passkey && (strict || !me.pair) && <p>This browser cannot use passkeys. Open this page in another one.</p>}
            <Choice><Button does={no}>Cancel</Button></Choice>
        </Dialog>
    );
};
