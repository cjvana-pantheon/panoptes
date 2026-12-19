import { expect, type Locator } from '@playwright/test';

// The desk and the portable design guide share the same native select.
export async function expectQueueField(choice: Locator, scope: string) {
  await choice.scrollIntoViewIfNeeded();
  const geometry = await choice.evaluate((select) => {
    if (!(select instanceof HTMLSelectElement)) throw new Error('Expected a native select');
    const label = select.labels?.item(0)?.getBoundingClientRect();
    if (!label) throw new Error('Missing label');
    const field = select.getBoundingClientRect();
    const style = getComputedStyle(select);
    if (!select.parentElement) throw new Error('Missing field wrapper');
    const arrow = getComputedStyle(select.parentElement, '::after');
    const centerX = field.right - parseFloat(arrow.right) - parseFloat(arrow.width) / 2;
    const centerY = field.top + parseFloat(arrow.top) + parseFloat(arrow.height) / 2;
    const start = field.top + select.clientTop + parseFloat(style.paddingTop);
    const text = document.createElement('canvas').getContext('2d');
    if (!text) throw new Error('Could not measure the option widths');
    text.font = [style.fontWeight, style.fontSize, style.fontFamily].join(' ');
    const widest = Math.max(
      ...Array.from(select.options, (option) => text.measureText(option.text).width)
    );
    const available =
      select.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight);
    return {
      appearance: style.appearance,
      arrow:
        arrow.content !== 'none' &&
        arrow.visibility === 'visible' &&
        arrow.pointerEvents === 'none' &&
        parseFloat(arrow.borderBottomWidth) > 0 &&
        parseFloat(arrow.width) > 0 &&
        parseFloat(arrow.height) > 0 &&
        document.elementFromPoint(centerX, centerY) === select,
      space: available - widest,
      height: field.height,
      inside: label.top >= field.top && label.left >= field.left && label.right <= field.right,
      gap: start - label.bottom,
      room: field.bottom - start - parseFloat(style.fontSize),
      hit:
        document.elementFromPoint(label.x + label.width / 2, label.y + label.height / 2) === select,
    };
  });
  expect(geometry.appearance, scope).toBe('none');
  expect(geometry.arrow, scope).toBe(true);
  expect(geometry.height, scope).toBeGreaterThanOrEqual(44);
  expect(geometry.space, scope).toBeGreaterThanOrEqual(-0.5);
  expect(geometry.gap, scope).toBeGreaterThanOrEqual(-0.5);
  expect(geometry.room, scope).toBeGreaterThanOrEqual(0);
  expect(geometry.inside, scope).toBe(true);
  expect(geometry.hit, scope).toBe(true);
}
