import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { Bell } from '@phosphor-icons/react/dist/ssr/Bell';
import { Checks } from '@phosphor-icons/react/dist/ssr/Checks';
import { Stack } from '@phosphor-icons/react/dist/ssr/Stack';
import { FileArrowUp } from '@phosphor-icons/react/dist/ssr/FileArrowUp';
import { WarningCircle } from '@phosphor-icons/react/dist/ssr/WarningCircle';
import { MagnifyingGlass } from '@phosphor-icons/react/dist/ssr/MagnifyingGlass';
const choices = [
  [MagnifyingGlass, 'Find a page'],
  [Stack, 'Workspaces'],
  [Checks, 'My work'],
  [FileArrowUp, 'Import report'],
  [Bell, 'Inbox'],
  [WarningCircle, 'Findings'],
];
export const icons =
  '<div class="icon-library">' +
  choices
    .map(([icon, title]) => {
      const render = (size, weight) =>
        renderToStaticMarkup(createElement(icon, { size, weight, 'aria-hidden': true }));
      return (
        '<div>' +
        render(36, 'regular') +
        '<span>' +
        title +
        '</span><div>' +
        render(18, 'regular') +
        render(18, 'bold') +
        '</div></div>'
      );
    })
    .join('') +
  '</div>';
