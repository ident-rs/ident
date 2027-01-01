/** A page that the browser kept may show somebody whose session is over, or say that it is still on its way, so in every view it is loaded again. */
export const neverKept = (): void => addEventListener('pageshow', (event) => event.persisted && location.reload());
