import { supported } from './ceremony.ts';
import type { Me } from './people.ts';
import { byId, focused } from './say.ts';

export const ways = (me: Pick<Me, 'passkey' | 'pair'> | null, passkey = false): void => {
    byId('prove-passkey').hidden = !supported(globalThis.PublicKeyCredential) || me?.passkey !== true;
    byId('prove-pair').hidden = passkey || me?.pair !== true;
    byId('no-proof').hidden = !byId('prove-passkey').hidden || !byId('prove-pair').hidden;
};

/** The first that can be done takes the focus. */
export const ready = (): void => void ['prove-passkey', 'own-password', 'no'].some((id) => focused(byId(id)));

export const proving = ({ prove, no }: { prove: (typed?: { password: string; code: string }) => Promise<void>; no: () => void }): void => {
    const value = (id: string): string => (byId(id) as HTMLInputElement).value;
    byId('prove-passkey').addEventListener('click', () => void prove());
    byId('prove-pair').addEventListener('submit', (event) => {
        event.preventDefault();
        void prove({ password: value('own-password'), code: value('own-code') });
    });
    byId('no').addEventListener('click', no);
};
