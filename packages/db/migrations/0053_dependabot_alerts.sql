-- A GitHub repository has one managed source. Its alert numbers are independent
-- of other repositories, deployments, activity and commit-specific CI receipts.
alter table provider_feeds drop constraint provider_feeds_provider_check;
alter table provider_feeds add constraint provider_feeds_provider_check
  check (provider in ('github','netlify','supabase','cloudflare','stripe','dependabot'));

create table dependabot_alerts (
  source text not null references provider_feeds(source)
    check (source ~ '^provider-dependabot-[a-f0-9]{16}$'),
  number integer not null check (number > 0),
  state text not null check (state in ('open','fixed','dismissed','auto_dismissed')),
  package_name text not null check (length(package_name) between 1 and 255),
  ecosystem text not null check (length(ecosystem) between 1 and 64),
  manifest_path text not null check (length(manifest_path) between 1 and 1024),
  severity text not null check (severity in ('low','medium','high','critical')),
  created_at timestamptz not null,
  updated_at timestamptz not null check (updated_at >= created_at),
  last_seen_at timestamptz not null,
  missing boolean not null default false,
  finding_id uuid unique references findings(id),
  primary key (source,number),
  check (state <> 'open' or finding_id is not null)
);

create index dependabot_recent on dependabot_alerts(source,updated_at desc,number desc);
create index dependabot_by_state on dependabot_alerts(source,state,updated_at desc,number desc);

-- The worker cannot erase history, change an alert's identity or change the
-- original creation date. A closed alert can first acquire a finding on reopen.
revoke update, delete, truncate on dependabot_alerts from panoptes_app;
grant select, insert on dependabot_alerts to panoptes_app;
grant update(state,package_name,ecosystem,manifest_path,severity,updated_at,last_seen_at,missing,finding_id)
  on dependabot_alerts to panoptes_app;
