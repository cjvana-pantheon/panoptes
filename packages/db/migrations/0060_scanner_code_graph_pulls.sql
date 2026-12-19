-- Code scanning, attack path graph and pull request scanning.
--
-- graph_nodes: one node per repository, branch and natural key (`table:public.x`). key is
-- `<repo>|<branch>|<natural>`; natural_key is `<repo>|<natural>`, what an admin's target mark and
-- the live half of the graph attach to. A node no longer read from its branch's tree is marked gone
-- (gone_at), never deleted.
--
-- graph_edges: what one node may do to another, with the evidence that proves it (file, line,
-- statement), whether it was inferred, and how strong a step it is (0 to 1). Gone like nodes.
--
-- chains: an attack path from an entry point to a target, or a toxic combination, per repository
-- and branch, with readable steps; status open, accepted (triaged), broken (a step disappeared), or
-- contradicted (the live catalog refutes a database step).
--
-- graph_target_marks: an admin's mark that a node is, or is not, a target, by natural key, kept
-- across rebuilds.
--
-- pull_requests: each pull request the scan saw open on a watched github.com repository, with what
-- its scan counted and one named reviewer's comments. Findings go on the pull request's own asset
-- (`pull:<repo>#<number>`, kind pull_request).

create table graph_nodes (
  id uuid primary key default gen_random_uuid(),
  kind text not null,
  key text not null unique,
  label text not null,
  attrs jsonb not null default '{}' check (jsonb_typeof(attrs) = 'object'),
  source text not null,
  updated_at timestamptz not null default now(),
  natural_key text not null default '',
  repo text not null default '',
  branch text not null default '',
  first_seen_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now(),
  gone_at timestamptz
);
create index graph_nodes_scope on graph_nodes (repo, branch, kind);
create index graph_nodes_natural on graph_nodes (natural_key);

create table graph_edges (
  id uuid primary key default gen_random_uuid(),
  kind text not null,
  from_node uuid not null references graph_nodes (id),
  to_node uuid not null references graph_nodes (id),
  attrs jsonb not null default '{}' check (jsonb_typeof(attrs) = 'object'),
  source text not null,
  updated_at timestamptz not null default now(),
  repo text not null default '',
  branch text not null default '',
  evidence jsonb not null default '{}' check (jsonb_typeof(evidence) = 'object'),
  inferred boolean not null default false,
  strength numeric not null default 1 check (strength >= 0 and strength <= 1),
  last_seen_at timestamptz not null default now(),
  gone_at timestamptz,
  unique (kind, from_node, to_node)
);
create index graph_edges_scope on graph_edges (repo, branch);
create index graph_edges_from on graph_edges (from_node);
create index graph_edges_to on graph_edges (to_node);

create table chains (
  id uuid primary key default gen_random_uuid(),
  key text not null unique,
  entry_node uuid not null references graph_nodes (id),
  target_node uuid not null references graph_nodes (id),
  path jsonb not null check (jsonb_typeof(path) = 'array'),
  weakest_edge uuid references graph_edges (id),
  score numeric not null,
  status text not null default 'open' check (
    status in ('open', 'accepted', 'broken', 'contradicted')
  ),
  computed_at timestamptz not null default now(),
  repo text not null default '',
  branch text not null default '',
  kind text not null default 'path' check (kind in ('path', 'combination')),
  rule text not null default 'path',
  severity text not null default 'low' check (
    severity in ('info', 'low', 'medium', 'high', 'critical')
  ),
  title text not null default '',
  steps jsonb not null default '[]' check (jsonb_typeof(steps) = 'array'),
  lowered text,
  first_seen_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now(),
  closed_at timestamptz,
  triage_reason text,
  triaged_by_kind text check (triaged_by_kind in ('account', 'token', 'system')),
  triaged_by_id uuid,
  triaged_at timestamptz,
  live_state text not null default 'not_checked' check (
    live_state in ('confirmed', 'absent', 'contradicted', 'not_checked')
  ),
  live_reason text,
  live_checked_at timestamptz
);
create index chains_scope on chains (repo, branch, status);
create index chains_entry on chains (entry_node);
create index chains_target on chains (target_node);
create index chains_live on chains (repo, branch, live_state);

create table graph_target_marks (
  natural_key text primary key,
  target boolean not null,
  reason text not null,
  marked_by_kind text not null check (marked_by_kind in ('account', 'token', 'system')),
  marked_by_id uuid,
  marked_at timestamptz not null default now()
);

create table pull_requests (
  id uuid primary key default gen_random_uuid(),
  repo_id uuid not null references repos (id) on delete cascade,
  number integer not null check (number > 0),
  title text not null check (length(title) <= 1000),
  author text check (length(author) <= 200),
  url text check (length(url) <= 2000),
  base_ref text not null check (length(base_ref) between 1 and 300),
  head_ref text not null check (length(head_ref) between 1 and 300),
  head_sha text not null check (length(head_sha) between 7 and 64),
  from_fork boolean not null default false,
  draft boolean not null default false,
  state text not null check (state in ('open', 'closed')),
  opened_at timestamptz,
  updated_at timestamptz,
  seen_at timestamptz not null,
  closed_at timestamptz,
  scanned_sha text check (length(scanned_sha) between 7 and 64),
  scanned_at timestamptz,
  scan jsonb not null default '{}' check (jsonb_typeof(scan) = 'object'),
  review_state text not null default 'no_login'
    check (review_state in ('read', 'no_login', 'not_permitted', 'not_run')),
  review_read_at timestamptz,
  review_comments jsonb not null default '[]' check (jsonb_typeof(review_comments) = 'array'),
  unique (repo_id, number)
);
create index pull_requests_state_idx on pull_requests (state, updated_at desc);

-- An administrator can remove a target mark. Nodes, edges, chains and pull requests are marked gone,
-- broken or closed rather than deleted directly.
grant delete on graph_target_marks to panoptes_app;
