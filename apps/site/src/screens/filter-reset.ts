import { useLayoutEffect, useReducer, useRef, type MouseEvent } from 'react';

/** Clear can disable the initiating button or replace the whole form. Keep
 * this hook above any keyed form so focus reaches the new input after commit.
 * A touch reset must leave room to read results without a virtual keyboard. */
export function useFilterReset() {
  const field = useRef<HTMLInputElement>(null);
  const [clears, returnToField] = useReducer((value: number) => value + 1, 0);
  useLayoutEffect(() => {
    if (!clears) return;
    field.current?.focus({ preventScroll: true });
    field.current?.scrollIntoView({ block: 'nearest', inline: 'nearest' });
  }, [clears]);
  function clear(reset: () => void) {
    return (event: MouseEvent<HTMLButtonElement>) => {
      reset();
      const source = event.nativeEvent;
      const pointer =
        typeof PointerEvent !== 'undefined' && source instanceof PointerEvent
          ? source.pointerType
          : '';
      const coarse = pointer ? pointer !== 'mouse' : window.matchMedia('(pointer: coarse)').matches;
      if (event.detail === 0 || !coarse) returnToField();
    };
  }
  return { field, clear };
}
