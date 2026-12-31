-- Every dispatch cycle looks up what each sink already did with a notice.
create index alert_sink_deliveries_notice_idx
  on public.alert_sink_deliveries (sink_id, notice_id)
  where notice_id is not null;
