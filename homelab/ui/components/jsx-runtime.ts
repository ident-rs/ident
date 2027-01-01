import type { JSX as All } from 'react/jsx-runtime';

export { Fragment, jsx, jsxs } from 'react/jsx-runtime';

type Word = 'br' | 'code' | 'dd' | 'dl' | 'dt' | 'h3' | 'li' | 'ol' | 'p' | 'small' | 'strong' | 'ul';

/** All that a screen may write itself. A list, a form, a button, a question come from the parts beside this file. */
export namespace JSX {
    export type Element = All.Element;
    export type ElementType = Word | ((props: never) => Element | null);
    export type IntrinsicElements = { [one in Word]: Pick<All.IntrinsicElements[one], 'children' | 'key'> };
    export type IntrinsicAttributes = All.IntrinsicAttributes;
    export type ElementChildrenAttribute = All.ElementChildrenAttribute;
    export type LibraryManagedAttributes<C, P> = All.LibraryManagedAttributes<C, P>;
}
