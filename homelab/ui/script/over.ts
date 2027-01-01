import { byId } from './say.ts';

/** The browser's own dialog, over the page. Escape does what `leave` does, which may be nothing: only the page closes it. */
export const over = (leave: () => void): ((open: boolean) => void) => {
    const dialog = byId('over') as HTMLDialogElement;
    let wanted = false;
    const left = (event: Event): void => {
        event.preventDefault();
        leave();
    };
    dialog.addEventListener('keydown', (event) => event.key === 'Escape' && !event.isComposing && left(event));
    dialog.addEventListener('cancel', left);
    // a browser can close it without asking, as at the gesture for Back
    dialog.addEventListener('close', () => {
        if (!wanted || dialog.open) return;
        dialog.showModal();
        leave();
    });
    return (open) => {
        wanted = open;
        if (open === dialog.open) return;
        if (open) dialog.showModal();
        else dialog.close();
    };
};
