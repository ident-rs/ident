/** @jsxImportSource react */
import { Radio } from '@base-ui/react/radio';
import { RadioGroup } from '@base-ui/react/radio-group';
import { Group } from './field.tsx';

/** One of two or three, each with what it means. One of many is `long`, and scrolls. */
export const Either = <T extends string>({ label, long = false, options, value, pick }: { label: string; long?: boolean; options: readonly { id: T; name: string; small?: string }[]; value: T; pick: (to: T) => void }) => (
    <Group label={label}>
        <RadioGroup className={long ? 'box picks' : 'box'} aria-label={label} value={value} onValueChange={pick}>
            {options.map(({ id, name, small }) => <label key={id} className="whether"><Radio.Root className="tickbox round" value={id}><Radio.Indicator className="ticked" /></Radio.Root><span>{name}{small !== undefined && <small>{small}</small>}</span></label>)}
        </RadioGroup>
    </Group>
);
