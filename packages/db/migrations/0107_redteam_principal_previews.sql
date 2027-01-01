-- Principal names identify credentials; public status never needs a credential fragment.
-- Remove legacy previews because a short authorization value can fit entirely in its suffix.
update redteam_principals set authorization_masked = 'Configured'
  where authorization_masked is not null;
alter table redteam_principals add constraint redteam_principals_authorization_preview_check
  check (authorization_masked is null or authorization_masked = 'Configured');
