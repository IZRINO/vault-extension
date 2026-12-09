const KEY = Symbol.for('vault.isolated.passkeyConditionalUi.v1');
type Listener = (input: HTMLInputElement) => void;
interface State {
  counts: WeakMap<HTMLInputElement, number>;
  listeners: Set<Listener>;
}

function state(): State {
  const holder = globalThis as Record<symbol, State | undefined>;
  return (holder[KEY] ??= { counts: new WeakMap(), listeners: new Set() });
}

export function setPasskeyConditionalActive(input: HTMLInputElement | undefined, active: boolean) {
  if (!input) return;
  const current = state();
  const count = current.counts.get(input) ?? 0;
  if (active) {
    current.counts.set(input, count + 1);
    for (const listener of current.listeners) listener(input);
  } else if (count <= 1) {
    current.counts.delete(input);
  } else {
    current.counts.set(input, count - 1);
  }
}

export function isPasskeyConditionalActive(input: Element | null | undefined): boolean {
  return input instanceof HTMLInputElement && (state().counts.get(input) ?? 0) > 0;
}

export function onPasskeyConditionalActive(listener: Listener): () => void {
  const current = state();
  current.listeners.add(listener);
  return () => { current.listeners.delete(listener); };
}
