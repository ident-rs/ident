import { undone } from './administering.ts';
import type { Administering, Common, Ports } from './administering.ts';
import { csv, dated } from './csv.ts';
import { counted, TOLD } from './told.ts';

/** Gives the lines to keep as a file, the first with the heads. The host notes it in the history before, or there is no file. */
export const keeping = <S extends Common>({ save }: Pick<Ports<S>, 'save'>, { ask, ending, say, warn, tell }: Pick<Administering<S>, 'ask' | 'ending' | 'say' | 'warn' | 'tell'>) =>
    async (called: string, lines: readonly (readonly string[])[]): Promise<void> => {
        const noted = await ask('POST', '/api/v1/admin/export', {});
        if ('refusal' in noted) {
            if (ending(noted.refusal.reason)) return;
            warn(undone(noted.refusal) ?? TOLD.failed);
        } else {
            const name = dated(called);
            save(name, csv(lines));
            say(`${name} is made, with ${counted(lines.length - 1, 'line', 'lines')}.`);
        }
        tell({ working: false });
    };
