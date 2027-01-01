-- The shared model ledger preserves charges through 2,000,000,000 micros. The workflow's
-- configured budget remains capped separately; these columns must retain the actual charge.
alter table redteam_workflows drop constraint redteam_workflows_spent_micros_check;
alter table redteam_workflows add constraint redteam_workflows_spent_micros_check
  check (spent_micros between 0 and 2000000000);
alter table redteam_agent_runs drop constraint redteam_agent_runs_budget_bound_micros_check;
alter table redteam_agent_runs add constraint redteam_agent_runs_budget_bound_micros_check
  check (budget_bound_micros between 0 and 2000000000);
alter table redteam_agent_runs drop constraint redteam_agent_runs_billed_micros_check;
alter table redteam_agent_runs add constraint redteam_agent_runs_billed_micros_check
  check (billed_micros between 0 and 2000000000);

-- Reports are complete durable records. Do not reject a valid report because of a column-length
-- limit or silently omit findings to make it fit.
alter table redteam_workflows drop constraint redteam_workflows_report_markdown_check;
