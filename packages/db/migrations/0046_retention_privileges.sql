-- This is a dedicated database. New operational tables keep their history
-- unless a migration explicitly grants an application cleanup path.
alter default privileges in schema public revoke delete on tables from panoptes_app;
revoke delete on all tables in schema public from panoptes_app;
grant delete on sessions, signin_links, reference_list_entries, baselines,
  identity_risk, inbox_health, saved_event_views to panoptes_app;

create index sessions_cleanup on sessions(expires_at, id);
create index links_cleanup on signin_links(expires_at, id);
