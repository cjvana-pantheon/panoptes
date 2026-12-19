-- A receipt changes the finding's severity, never the scope of a prior review.
-- Missing or reconstructed history cannot establish what the reviewer saw.
alter table findings add column false_positive_severity text
  check (false_positive_severity is null or (
    status = 'false_positive' and false_positive_severity in ('info','low','medium','high','critical')
  ));

-- Only an unambiguous original decision at the current resolution time qualifies.
-- A repeated decision without a matching transition stays unverified until reviewed.
with original as (
  select finding_id, at, min(severity) as severity
    from report_finding_history
   where transition = 'false_positive'
   group by finding_id, at
  having count(*) = 1 and not bool_or(reconstructed)
)
update findings f set false_positive_severity = original.severity
  from original
 where f.status = 'false_positive' and original.finding_id = f.id and original.at = f.resolved_at;
