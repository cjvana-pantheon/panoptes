-- Per-engine scanner execution health and partial-coverage ledger.
-- Records the real outcome of each scanner engine per job (or out-of-band run) so
-- scans.engines_status reports per-engine health instead of inferring health from
-- parent scan_jobs.kind.
--
-- Least-privilege role contract:
-- - panoptes_app: SELECT, INSERT (append-only; no UPDATE, DELETE, TRUNCATE).
-- - panoptes_scanner: SELECT, INSERT (append-only; no UPDATE, DELETE, TRUNCATE).

create table scan_engine_runs (
  id uuid primary key default gen_random_uuid(),
  job_id uuid references scan_jobs (id) on delete cascade,
  job_kind text not null check (valid_identifier(job_kind)),
  repo_id uuid references repos (id) on delete set null,
  repo_name text check (
    repo_name is null
    or (
      length(repo_name) between 1 and 120
      and repo_name = btrim(repo_name)
      and repo_name !~ '[[:cntrl:]]'
    )
  ),
  branch text check (
    branch is null
    or (
      length(branch) between 1 and 100
      and branch = btrim(branch)
      and branch !~ '[[:cntrl:]]'
    )
  ),
  engine text not null check (
    engine in (
      'opengrep',
      'gitleaks',
      'kingfisher',
      'trivy',
      'syft',
      'osv',
      'zizmor',
      'actionlint',
      'nuclei_passive',
      'pqc',
      'cloud_posture',
      'k8s_posture',
      'host_posture'
    )
  ),
  outcome text not null check (outcome in ('ok', 'partial', 'failed', 'not_run')),
  findings_count integer not null default 0 check (findings_count >= 0),
  failure_reason text check (
    failure_reason is null
    or (
      length(failure_reason) between 1 and 240
      and failure_reason !~ '[[:cntrl:]]'
    )
  ),
  partial_coverage boolean not null default false,
  started_at timestamptz not null,
  finished_at timestamptz not null,
  check (finished_at >= started_at)
);

create index scan_engine_runs_engine_finished_idx
  on scan_engine_runs (engine, finished_at desc, id desc);
create index scan_engine_runs_engine_outcome_finished_idx
  on scan_engine_runs (engine, outcome, finished_at desc, id desc);
create index scan_engine_runs_job_idx
  on scan_engine_runs (job_id);
create index scan_engine_runs_repo_branch_engine_idx
  on scan_engine_runs (repo_id, branch, engine, finished_at desc);

revoke all on scan_engine_runs from public;
grant select, insert on scan_engine_runs to panoptes_app;
revoke update, delete, truncate on scan_engine_runs from panoptes_app;
grant select, insert on scan_engine_runs to panoptes_scanner;
revoke update, delete, truncate on scan_engine_runs from panoptes_scanner;
