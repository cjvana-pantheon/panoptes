-- Each report format has its own receipt chain and release baseline.
alter table intake_reports drop constraint intake_reports_format_check;
alter table intake_reports add constraint intake_reports_format_check
  check (format in ('issues', 'sarif', 'cyclonedx', 'opengrep'));
