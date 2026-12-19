-- Accounts and assets are disabled or retired in place. The job ledger, versions and
-- notes also survive changes to their parent records. Retain targeted cleanup privileges
-- for session expiry, reference data, saved queries and derived statistics.
revoke delete on accounts, api_tokens, assets, jobs, identities, analysis_items, detections from panoptes_app;
revoke update on finding_comments, case_notes, detection_versions from panoptes_app;
