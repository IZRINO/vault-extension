import { describe, expect, it, vi } from 'vitest';
import { isPasskeyConditionalActive, onPasskeyConditionalActive, setPasskeyConditionalActive } from './conditional-ui-state';

describe('passkey conditional UI isolated-world coordination', () => {
  it('tracks active webauthn inputs with reference counting and notifies listeners', () => {
    const input = {} as HTMLInputElement;
    // Provide minimal HTMLInputElement prototype check in Node test environment.
    const Original = globalThis.HTMLInputElement;
    class FakeInput {}
    globalThis.HTMLInputElement = FakeInput as unknown as typeof HTMLInputElement;
    try {
      const target = new FakeInput() as unknown as HTMLInputElement;
      const onActive = vi.fn();
      const off = onPasskeyConditionalActive(onActive);
      expect(isPasskeyConditionalActive(target)).toBe(false);
      setPasskeyConditionalActive(target, true);
      expect(isPasskeyConditionalActive(target)).toBe(true);
      expect(onActive).toHaveBeenCalledTimes(1);
      expect(onActive).toHaveBeenCalledWith(target);
      setPasskeyConditionalActive(target, true);
      setPasskeyConditionalActive(target, false);
      expect(isPasskeyConditionalActive(target)).toBe(true);
      setPasskeyConditionalActive(target, false);
      expect(isPasskeyConditionalActive(target)).toBe(false);
      off();
      setPasskeyConditionalActive(target, true);
      expect(onActive).toHaveBeenCalledTimes(2);
      setPasskeyConditionalActive(target, false);
      expect(isPasskeyConditionalActive(input)).toBe(false);
    } finally {
      globalThis.HTMLInputElement = Original;
    }
  });
});
