alter table redteam_workflows drop constraint redteam_workflows_execution_mode_check;
alter table redteam_workflows add constraint redteam_workflows_execution_mode_check
  check (execution_mode in ('scans', 'agents', 'hybrid', 'offensive'));
