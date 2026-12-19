-- One write-only OpenTelemetry Logs source per grant. The existing column
-- grants only permit recording last use and revoking a token after creation.
alter table api_tokens add column collector text;
alter table api_tokens add constraint collector_grant_shape check (collector is null or (
  scopes = array['run']::text[] and ci is null
  and collector ~ '^[a-z0-9][a-z0-9._-]{0,94}$'
));
