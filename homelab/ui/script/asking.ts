/** Gives a question an entry of its own in the tab's history, so that the browser's Back closes it and stays on the page. */
export const asking = (close: () => void): ((open: boolean) => void) => {
    let at: string | null = null;
    let wanted = false;
    const begin = (): void => {
        history.scrollRestoration = 'manual';
        history.pushState('question', '');
        at = location.hash;
    };
    addEventListener('popstate', () => {
        if (history.state !== 'question') history.scrollRestoration = 'auto';
        if (at === null || history.state === 'question' || location.hash !== at) return;
        at = null;
        close();
        if (wanted && at === null) begin();
    });
    return (open) => {
        wanted = open;
        if (open && at === null) begin();
        else if (!open && at !== null) {
            at = null;
            history.back();
        }
    };
};
