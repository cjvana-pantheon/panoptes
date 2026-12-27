// A stand-in for one Jira Cloud site that keeps its issues, so a test can run the sync twice, lose an
// answer after the work was done, or have a person edit a ticket in between. It refuses what Jira
// refuses: unknown fields and options, a description over the limit, and a wrong token.

export const FAKE_SITE = 'https://acme.atlassian.net';
export const FAKE_EMAIL = 'sync@example.com';
export const FAKE_TOKEN = 'synthetic-token-value';
export const SYNC_ACCOUNT = 'account-sync';
export const PERSON = 'account-person';

type Json = Record<string, unknown>;
interface Option {
  id: string;
  value: string;
}

export interface FakeField {
  fieldId: string;
  name: string;
  required?: boolean;
  hasDefaultValue?: boolean;
  schema: { type: string };
  allowedValues?: Option[];
}

export interface FakeIssue {
  id: string;
  key: string;
  creator: string;
  status: string;
  fields: Json;
  changes: { author: string; created: string; items: Json[] }[];
  comments: { author: string; body: unknown }[];
  attachments: { filename: string; text: string }[];
  formerKeys: string[];
  /** In the search index. A new issue is not until the fake indexes it. */
  indexed: boolean;
}

export interface FakeRequest {
  method: string;
  path: string;
  body: Json;
}

/**
 * How a matched request goes wrong. `lost`: the site does the work and the answer never arrives.
 * `dropped`: the connection fails before the site sees it. `dropped twice`: the same for a site with
 * two addresses, which Node reports as one error that holds both.
 */
export type Fault =
  | 'lost'
  | 'dropped'
  | 'dropped twice'
  | { status: number; headers?: Record<string, string>; body?: string; after?: boolean };

const options = (first: number, ...values: string[]): Option[] =>
  values.map((value, index) => ({ id: String(first + index), value }));

export const FAKE_FIELDS: readonly FakeField[] = [
  { fieldId: 'summary', name: 'Summary', required: true, schema: { type: 'string' } },
  { fieldId: 'issuetype', name: 'Issue Type', required: true, schema: { type: 'issuetype' } },
  { fieldId: 'project', name: 'Project', required: true, schema: { type: 'project' } },
  { fieldId: 'description', name: 'Description', schema: { type: 'string' } },
  { fieldId: 'labels', name: 'Labels', schema: { type: 'array' } },
  {
    fieldId: 'customfield_10001',
    name: 'Severity',
    schema: { type: 'option' },
    allowedValues: options(201, 'Critical', 'High', 'Medium', 'Low', 'Info', 'Accepted'),
  },
  {
    fieldId: 'customfield_10002',
    name: 'Known exploited',
    schema: { type: 'option' },
    allowedValues: options(301, 'Yes', 'No'),
  },
];

const STATUSES: Readonly<Record<string, string>> = {
  'To Do': 'new',
  'In Progress': 'indeterminate',
  Done: 'done',
  Rejected: 'done',
};

const json = (status: number, body: unknown, headers: Record<string, string> = {}) =>
  new Response(body === null ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  });
const refused = (status: number, message: string, errors: Json = {}) =>
  json(status, { errorMessages: message === '' ? [] : [message], errors });

/** The same document with its keys in another order, as Jira gives it back. */
const stored = (value: unknown): unknown =>
  Array.isArray(value)
    ? value.map(stored)
    : typeof value === 'object' && value !== null
      ? Object.fromEntries(
          Object.entries(value)
            .reverse()
            .map(([key, entry]) => [key, stored(entry)])
        )
      : value;

const documentText = (value: unknown): string =>
  Array.isArray(value)
    ? value.map(documentText).join('')
    : typeof value === 'object' && value !== null
      ? `${typeof (value as Json).text === 'string' ? String((value as Json).text) : ''}${documentText((value as Json).content ?? [])}`
      : '';

export class FakeJira {
  readonly issues: FakeIssue[] = [];
  readonly requests: FakeRequest[] = [];
  fields: FakeField[] = structuredClone([...FAKE_FIELDS]);
  issueTypes: Option[] = [{ id: '10101', value: 'Task' }];
  /** `requires`: a field its screen demands, which the sync never sends. */
  transitions: { id: string; name: string; to: string; requires?: string }[] = [
    { id: '11', name: 'Start work', to: 'In Progress' },
    { id: '21', name: 'Reject', to: 'Rejected' },
    { id: '31', name: 'Done', to: 'Done' },
    { id: '41', name: 'Reopen', to: 'To Do' },
  ];
  /** Entries per page, small so that every list takes more than one. */
  pageSize = 2;
  /** The login the site knows, and the account behind it. */
  email = FAKE_EMAIL;
  account = SYNC_ACCOUNT;
  /** Whether a new issue shows up in search at once. */
  indexing = true;
  now = new Date('2026-12-05T12:00:00Z');
  /** Runs before each request is handled. */
  onRequest: ((request: FakeRequest) => void | Promise<void>) | undefined;
  private readonly hidden = new Set<string>();
  private readonly faults: { match: RegExp; fault: Fault; times: number }[] = [];
  private next = 100;

  /** Every request that could change something, as `METHOD path`. */
  get writes(): string[] {
    return this.requests
      .filter(({ method, path }) => method !== 'GET' && !/\/(?:search\/jql|bulkfetch)$/.test(path))
      .map(({ method, path }) => `${method} ${path}`);
  }

  /** Goes wrong for the next `times` requests whose `METHOD path` matches. */
  fail(match: RegExp, fault: Fault, times = 1): void {
    this.faults.push({ match, fault, times });
  }

  recover(): void {
    this.faults.length = 0;
  }

  issue(key: string): FakeIssue {
    const found = this.find(key);
    if (!found) throw new Error(`No issue ${key}`);
    return found;
  }

  text(key: string): string {
    return documentText(this.issue(key).fields.description);
  }

  index(): void {
    for (const issue of this.issues) issue.indexed = true;
  }

  hide(key: string): void {
    this.hidden.add(this.issue(key).id);
  }

  show(key: string): void {
    this.hidden.delete(this.issues.find((issue) => issue.key === key)!.id);
  }

  /** Sets a field the way a person would in the browser. */
  edit(key: string, field: string, value: unknown, author = PERSON): void {
    const issue = this.issue(key);
    issue.fields[field] = value;
    this.record(issue, author, [{ field, fieldId: field }]);
  }

  move(key: string, status: string, author = PERSON): void {
    const issue = this.issue(key);
    issue.status = status;
    this.record(issue, author, [
      { field: 'resolution', fieldId: 'resolution' },
      { field: 'status', fieldId: 'status' },
    ]);
  }

  rename(key: string, to: string): void {
    const issue = this.issue(key);
    issue.formerKeys.push(issue.key);
    issue.key = to;
  }

  add(over: Partial<FakeIssue> & { fields: Json }): FakeIssue {
    const number = this.next++;
    const issue: FakeIssue = {
      id: String(10_000 + number),
      key: `SEC-${number}`,
      creator: PERSON,
      status: 'To Do',
      changes: [],
      comments: [],
      attachments: [],
      formerKeys: [],
      indexed: this.indexing,
      ...over,
    };
    this.issues.push(issue);
    return issue;
  }

  readonly fetcher: typeof fetch = async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : input);
    const raw =
      typeof init?.body === 'string'
        ? init.body
        : init?.body instanceof Uint8Array
          ? Buffer.from(init.body).toString('utf8')
          : '';
    const headers = new Headers(init?.headers);
    const multipart = headers.get('content-type')?.startsWith('multipart/') === true;
    const request: FakeRequest = {
      method: init?.method ?? 'GET',
      path: decodeURIComponent(url.pathname).replace('/rest/api/3', ''),
      body: multipart ? { multipart: raw } : raw === '' ? {} : (JSON.parse(raw) as Json),
    };
    this.requests.push(request);
    await this.onRequest?.(request);
    const planned = this.faults.find(
      ({ match, times }) => times > 0 && match.test(`${request.method} ${request.path}`)
    );
    if (planned) planned.times -= 1;
    const fault = planned?.fault;
    const refusal = () =>
      Object.assign(new Error('connect ECONNREFUSED'), {
        code: 'ECONNREFUSED',
        syscall: 'connect',
      });
    if (fault === 'dropped') throw refusal();
    if (fault === 'dropped twice') {
      throw Object.assign(new AggregateError([refusal(), refusal()]), { code: 'ECONNREFUSED' });
    }
    if (typeof fault === 'object' && fault.after !== true) {
      return new Response(fault.body ?? '{}', {
        status: fault.status,
        ...(fault.headers ? { headers: fault.headers } : {}),
      });
    }
    const basic = Buffer.from(`${this.email}:${FAKE_TOKEN}`).toString('base64');
    const answer =
      headers.get('authorization') === `Basic ${basic}`
        ? this.handle(request, url)
        : refused(401, 'Client must be authenticated to access this resource.');
    if (fault === 'lost') throw new Error('socket hang up');
    if (fault !== undefined) return new Response(fault.body ?? '{}', { status: fault.status });
    return answer;
  };

  private find(ref: string): FakeIssue | undefined {
    return this.issues.find(
      (issue) =>
        !this.hidden.has(issue.id) &&
        (issue.id === ref || issue.key === ref || issue.formerKeys.includes(ref))
    );
  }

  private record(issue: FakeIssue, author: string, items: Json[]): void {
    this.now = new Date(this.now.getTime() + 1_000);
    issue.changes.push({ author, created: this.now.toISOString(), items });
  }

  private view(issue: FakeIssue, wanted: readonly string[]): Json {
    const all: Json = {
      ...issue.fields,
      status: { name: issue.status, statusCategory: { key: STATUSES[issue.status] } },
      creator: { accountId: issue.creator },
      attachment: issue.attachments.map(({ filename }) => ({ filename })),
    };
    return {
      id: issue.id,
      key: issue.key,
      fields: Object.fromEntries(wanted.map((field) => [field, all[field] ?? null])),
    };
  }

  private page(url: URL, name: string, rows: readonly unknown[]): Response {
    const startAt = Number(url.searchParams.get('startAt') ?? 0);
    const size = Math.min(Number(url.searchParams.get('maxResults') ?? 50), this.pageSize);
    return json(200, {
      startAt,
      maxResults: size,
      total: rows.length,
      [name]: rows.slice(startAt, startAt + size),
    });
  }

  /** What Jira would say about these fields, or null when it takes them. */
  private check(fields: Json): Json | null {
    const errors: Json = {};
    for (const [id, value] of Object.entries(fields)) {
      const field = this.fields.find(({ fieldId }) => fieldId === id);
      if (!field) {
        errors[id] =
          `Field '${id}' cannot be set. It is not on the appropriate screen, or unknown.`;
      } else if (field.schema.type === 'option' && !this.option(field, value)) {
        errors[id] = `Option id 'null' is not valid`;
      }
    }
    if (documentText(fields.description).length > 32_767) {
      errors.description = 'The entered text is too long. It exceeds the allowed limit.';
    }
    return Object.keys(errors).length > 0 ? errors : null;
  }

  private option(field: FakeField, value: unknown): Option | undefined {
    const wanted = value as Partial<Option> | null;
    return field.allowedValues?.find(
      (option) => option.id === wanted?.id || option.value === wanted?.value
    );
  }

  private accept(fields: Json): Json {
    return Object.fromEntries(
      Object.entries(fields).map(([id, value]) => {
        const field = this.fields.find(({ fieldId }) => fieldId === id);
        return [id, field?.schema.type === 'option' ? this.option(field, value) : stored(value)];
      })
    );
  }

  private handle({ method, path, body }: FakeRequest, url: URL): Response {
    if (path === '/myself') return json(200, { accountId: this.account });
    const meta = /^\/issue\/createmeta\/([^/]+)\/issuetypes(?:\/(\d+))?$/.exec(path);
    if (meta) {
      if (meta[1] !== 'SEC') return refused(404, 'No project could be found with that key.');
      return meta[2] === undefined
        ? this.page(
            url,
            'issueTypes',
            this.issueTypes.map(({ id, value }) => ({ id, name: value }))
          )
        : this.page(url, 'fields', this.fields);
    }
    if (path === '/search/jql') {
      const label = /^labels = "([^"]+)"$/.exec(String(body.jql))?.[1];
      const hits = this.issues.filter(
        (issue) =>
          issue.indexed &&
          !this.hidden.has(issue.id) &&
          (issue.fields.labels as string[]).includes(label ?? '')
      );
      const start = Number(body.nextPageToken ?? 0);
      const end = start + this.pageSize;
      return json(200, {
        issues: hits.slice(start, end).map((issue) => this.view(issue, body.fields as string[])),
        ...(end < hits.length ? { nextPageToken: String(end) } : { isLast: true }),
      });
    }
    if (path === '/issue/bulkfetch') {
      const refs = body.issueIdsOrKeys as string[];
      return json(200, {
        issues: refs.flatMap((ref) => {
          const issue = this.find(ref);
          return issue ? [this.view(issue, body.fields as string[])] : [];
        }),
        issueErrors: [],
      });
    }
    if (path === '/issue' && method === 'POST') {
      const fields = body.fields as Json;
      const errors = this.check(fields);
      if (errors) return refused(400, '', errors);
      const issue = this.add({ creator: this.account, fields: this.accept(fields) });
      return json(201, { id: issue.id, key: issue.key });
    }
    const [, ref = '', rest = ''] = /^\/issue\/([^/]+)(\/.*)?$/.exec(path) ?? [];
    const issue = this.find(ref);
    if (!issue)
      return refused(404, 'Issue does not exist or you do not have permission to see it.');
    if (rest === '' && method === 'GET') {
      return json(200, this.view(issue, (url.searchParams.get('fields') ?? '').split(',')));
    }
    if (rest === '' && method === 'PUT') {
      const fields = body.fields as Json;
      const errors = this.check(fields);
      if (errors) return refused(400, '', errors);
      Object.assign(issue.fields, this.accept(fields));
      this.record(
        issue,
        this.account,
        Object.keys(fields).map((fieldId) => ({ fieldId, field: fieldId }))
      );
      return json(204, null);
    }
    if (rest === '/changelog') {
      return this.page(
        url,
        'values',
        issue.changes.map(({ author, ...change }) => ({ ...change, author: { accountId: author } }))
      );
    }
    if (rest === '/transitions' && method === 'GET') {
      return json(200, {
        transitions: this.transitions
          .filter(({ to }) => to !== issue.status)
          .map(({ id, name, to }) => ({
            id,
            name,
            to: { name: to, statusCategory: { key: STATUSES[to] } },
          })),
      });
    }
    if (rest === '/transitions') {
      const id = (body.transition as Json).id;
      const transition = this.transitions.find((entry) => entry.id === id);
      if (!transition || transition.to === issue.status) {
        return refused(
          400,
          'It seems that you have tried to perform an illegal workflow operation.'
        );
      }
      if (transition.requires !== undefined) {
        return refused(400, '', { [transition.requires]: 'This field is required.' });
      }
      this.move(issue.key, transition.to, this.account);
      return json(204, null);
    }
    if (rest === '/comment' && method === 'GET') {
      return json(200, {
        comments: [...issue.comments]
          .reverse()
          .map(({ author, body: text }) => ({ author: { accountId: author }, body: text })),
      });
    }
    if (rest === '/comment') {
      issue.comments.push({ author: this.account, body: stored(body.body) });
      return json(201, { id: String(issue.comments.length) });
    }
    if (rest === '/attachments') {
      const text = String(body.multipart);
      issue.attachments.push({
        filename: /filename="([^"]+)"/.exec(text)?.[1] ?? '',
        text: text.slice(text.indexOf('\r\n\r\n') + 4, text.lastIndexOf('\r\n--')),
      });
      return json(200, []);
    }
    return refused(404, 'No such resource.');
  }
}
