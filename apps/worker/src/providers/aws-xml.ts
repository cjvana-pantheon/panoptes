// Reads the XML that the EC2 Query API answers with. EC2 nests lists of `<item>` inside `<item>`,
// so an element's end can only be found by counting, not by looking for the next closing tag.
import { ReadError } from './read.js';

export interface XmlElement {
  readonly name: string;
  readonly children: XmlElement[];
  text: string;
}

/** The root element. Attributes, comments and declarations are dropped; entities stay as sent. */
export function parseXml(xml: string): XmlElement {
  const document: XmlElement = { name: '', children: [], text: '' };
  const open = [document];
  for (const [token, tag] of xml.matchAll(/<([^<>]*)>|[^<>]+/g)) {
    const parent = open.at(-1)!;
    if (tag === undefined) {
      parent.text += token;
    } else if (tag.startsWith('/')) {
      if (open.length === 1 || open.pop()!.name !== tag.slice(1).trim()) {
        throw new ReadError('malformed');
      }
    } else if (!/^[?!]/.test(tag)) {
      const element: XmlElement = { name: /^[^\s/]*/.exec(tag)![0], children: [], text: '' };
      parent.children.push(element);
      if (!tag.endsWith('/')) open.push(element);
    }
  }
  const [root] = document.children;
  if (open.length !== 1 || document.children.length !== 1 || !root) {
    throw new ReadError('malformed');
  }
  return root;
}

/** The items of a list directly inside this element. None when it has no such list. */
export function itemsOf(element: XmlElement, list: string): XmlElement[] {
  return element.children
    .filter((child) => child.name === list)
    .flatMap((child) => child.children.filter((item) => item.name === 'item'));
}

/** The text of an element directly inside this one, never of one nested deeper. */
export function textOf(element: XmlElement, name: string): string | undefined {
  return element.children.find((child) => child.name === name)?.text.trim() || undefined;
}
