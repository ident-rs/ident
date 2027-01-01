import { all, byId, filled } from './say.ts';
import { sheetOf } from './when.ts';

// the codes are in the page's text alone, and a tab that would drop them asks first
const keep = (event: Event): void => event.preventDefault();

export const list = (codes: string, username: string): void => {
    const [page = '', , day = ''] = sheetOf(location.href, username);
    filled(byId('sheet'), { page, username, day });
    const line = byId('code');
    if (!(line instanceof HTMLTemplateElement)) throw new Error('code is no template');
    const lines = codes.split(' ').map((code) => {
        const copy = document.importNode(line.content, true);
        copy.querySelector('li')?.append(code);
        return copy;
    });
    byId('list').replaceChildren(...lines);
    addEventListener('beforeunload', keep);
};

export const keeping = (show: (state: 'copied' | 'uncopied') => void, kept: () => void): void => {
    const sheet = (): string => [...all('#sheet span, #list li')].map((line) => line.textContent).join(String.fromCharCode(10));
    byId('copy').addEventListener('click', () => void navigator.clipboard.writeText(sheet()).then(() => show('copied'), () => show('uncopied')));
    byId('print').addEventListener('click', () => print());
    const gone = (): void => {
        byId('list').replaceChildren();
        removeEventListener('beforeunload', keep);
    };
    byId('kept').addEventListener('click', () => {
        gone();
        kept();
    });
    // the browser may keep the page, but not the codes in it
    addEventListener('pagehide', gone);
};
