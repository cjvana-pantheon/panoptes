-- A CI grant can either import a report or evaluate a release for one exact
-- source. Its scope and source cannot be edited after issuance.
alter table api_tokens add column ci jsonb;
alter table api_tokens add constraint ci_grant_shape check (ci is null or (
  scopes = array['run']::text[] and jsonb_typeof(ci) = 'object'
  and ci ?& array['purpose','repository','workspace','branch']
  and ci - array['purpose','repository','workspace','branch']::text[] = '{}'::jsonb
  and jsonb_typeof(ci->'purpose') = 'string'
  and ci->>'purpose' in ('report','release')
  and jsonb_typeof(ci->'repository') = 'string' and length(ci->>'repository') between 1 and 100
  and jsonb_typeof(ci->'workspace') = 'string' and length(ci->>'workspace') between 1 and 300
  and jsonb_typeof(ci->'branch') = 'string' and length(ci->>'branch') between 1 and 100
));
revoke update on api_tokens from panoptes_app;
grant update(revoked_at, last_used_at) on api_tokens to panoptes_app;
