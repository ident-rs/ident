// Each line below is an error in a screen: tsc fails here if one of them is none any more.
import { Button } from '../components/button.tsx';
import { List } from '../components/list.tsx';

// @ts-expect-error
export const Table = () => <table />;
// @ts-expect-error
export const Ask = () => <dialog open />;
// @ts-expect-error
export const Press = () => <button />;
// @ts-expect-error
export const Type = () => <input />;
// @ts-expect-error
export const Rows = () => <div />;
// @ts-expect-error
export const Look = () => <p style={{ color: 'red' }} />;
// @ts-expect-error
export const Named = () => <p className="row" />;
// @ts-expect-error
export const Act = () => <p onClick={() => undefined} />;
// @ts-expect-error
export const Dress = () => <Button does={() => undefined} style={{ color: 'red' }}>Go</Button>;
// @ts-expect-error
export const Bare = () => <List rows={[]} />;
