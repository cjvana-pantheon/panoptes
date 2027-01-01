-- A single shared-ledger charge is capped at 2,000,000,000 micros, but cumulative workflow
-- spend and the red-team run's recorded bound or charge can exceed that ceiling. Keep those
-- values as exact bigint decimals; the per-workflow budget admission remains an integer rule.

alter table redteam_workflows drop constraint redteam_workflows_spent_micros_check;
alter table redteam_workflows alter column spent_micros type bigint;
alter table redteam_workflows add constraint redteam_workflows_spent_micros_check
  check (spent_micros between 0 and 9223372036854775807);

alter table redteam_agent_runs drop constraint redteam_agent_runs_budget_bound_micros_check;
alter table redteam_agent_runs alter column budget_bound_micros type bigint;
alter table redteam_agent_runs add constraint redteam_agent_runs_budget_bound_micros_check
  check (budget_bound_micros between 0 and 9223372036854775807);

alter table redteam_agent_runs drop constraint redteam_agent_runs_billed_micros_check;
alter table redteam_agent_runs alter column billed_micros type bigint;
alter table redteam_agent_runs add constraint redteam_agent_runs_billed_micros_check
  check (billed_micros between 0 and 9223372036854775807);
