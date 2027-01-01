import { byId } from './say.ts';

export const renaming = (save: (name: string) => void): { called: (name: string | null, account: string) => void; saved: () => void } => {
    const field = byId('name') as HTMLInputElement;
    let now: string | null = null;
    let whose = '';
    const opened = (on: boolean): void => {
        byId('naming').hidden = !on;
        byId('named').hidden = on;
    };
    byId('rename').addEventListener('click', () => {
        field.value = now ?? '';
        field.setAttribute('aria-invalid', 'false');
        opened(true);
        field.select();
    });
    byId('naming').addEventListener('submit', (event) => {
        event.preventDefault();
        save(field.value);
    });
    const closed = (): void => {
        opened(false);
        byId('rename').focus();
    };
    byId('naming').addEventListener('keydown', ({ key }) => key === 'Escape' && closed());
    byId('naming').querySelector('[type="button"]')?.addEventListener('click', closed);
    return {
        called: (name, account) => {
            byId('rename').hidden = name === null;
            if (name !== now || account !== whose) opened(false);
            [now, whose] = [name, account];
        },
        saved: () => opened(false),
    };
};
