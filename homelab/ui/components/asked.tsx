/** @jsxImportSource react */
import type { ReactNode } from 'react';
import { described } from '../script/decision.ts';

const WORDS: Readonly<Record<string, ReactNode>> = {
    openid: 'Know that it is you',
    profile: 'See your name and username',
    email: 'See your email address',
    groups: 'See your groups',
    offline_access: 'Keep this access when you are not using it',
};
/** What an application asks for, and where it will use it. */
export const Asked = ({ scope, resource }: { scope: string; resource: string }) => (
    <>
        <ul>{described(scope).map(({ name, scope: one }) => <li key={one}>{WORDS[name] ?? <><strong>{one}</strong>, which this page cannot explain</>}</li>)}</ul>
        {resource !== '' && <p>For use at <strong>{resource}</strong>.</p>}
    </>
);
