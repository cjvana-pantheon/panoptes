// Local UI demonstrations use only synthetic rows in an isolated, disposable database.
import type { Sql } from '@panoptes/db';
const scope = (name: string, n: number) => 'provider-' + name + '-' + String(n).padStart(16, '0');
export const siteSource = scope('netlify', 1);

export async function seedProviderCoverage(db: Sql): Promise<void> {
  const now = new Date();
  const old = new Date(now.getTime() - 1_800_000);
  const published = 'd'.repeat(40);
  const previous = 'e'.repeat(40);
  const network = scope('cloudflare', 2);
  const archive = scope('github', 3);
  await db`insert into provider_feeds(source,provider,label,configured,created_at,next_attempt_at,last_ok_at,collected_through,last_error)
    values
      (${siteSource},'netlify','Website',true,${now},${now},${now},${now},null),
      (${network},'cloudflare','Account',true,${now},${now},null,null,'not_permitted'),
      (${archive},'github','Archive',true,${old},${now},${old},${old},null),
      (${scope('github', 4)},'github','Preview',true,${now},${now},null,null,null),
      (${scope('supabase', 5)},'supabase','Workspace',true,${now},${now},${now},${now},null),
      (${scope('supabase', 6)},'supabase','History',true,${old},${now},${now},${old},null),
      ('provider-stripe','stripe','stripe',false,${now},${now},null,null,null)`;
  await db`update provider_feeds set commit_sha=${published},previous_sha=${previous},deployment_state='published',
    deployment_environment='production',deployment_at=${now},last_received=1,last_inserted=1,inserted_total=1 where source=${siteSource}`;
  await db`update provider_feeds set commit_sha=${previous},deployment_state='failure',deployment_at=${old} where source=${archive}`;
  await db`insert into intake_reports(digest,repository,workspace,branch,channel,format,count,duplicates,skipped,actor_kind,commit_sha)
    values (repeat('d',64),'sample','apps/web','main','ui','issues',0,0,0,'system',${published})`;
  await db`insert into events(at,source,actor_kind,action,outcome,ingest_key) values
    (${now},${siteSource},'system','deployment_published','success','release-row'),
    (${old},${archive},'system','deployment_recorded','failure','request-row'),
    (${now},'demo','system','export','success','export-row'),
    (${old},'demo','system','role_change','success','change-row')`;
  const success = db.json({
    provider: 'netlify',
    inserted: 1,
    received: 1,
    revision_changed: true,
    error: null,
  });
  const problem = db.json({
    provider: 'cloudflare',
    inserted: 0,
    received: 0,
    revision_changed: false,
    error: 'not_permitted',
  });
  await db`insert into audit_log(at,actor_kind,capability,target_kind,target_id,outcome,args) values
    (${now},'system','providers.collect','provider_feed',${siteSource},'ok',${success}),
    (${old},'system','providers.collect','provider_feed',${network},'error',${problem})`;
}

export async function seedActivityJobs(db: Sql): Promise<void> {
  await db`insert into jobs(kind,state,created_at,run_after,finished_at,attempts)
    select 'baselines.refresh','done',now()-n*interval '10 minutes',now()-n*interval '10 minutes',now()-n*interval '10 minutes'+interval '5 seconds',1
    from generate_series(1,26) as n`;
  await db`insert into jobs(kind,state,created_at,run_after,attempts,finished_at,error)
    values ('detections.evaluate','queued',now()-interval '4 minutes',now()-interval '2 minutes',0,null,null),
      ('baselines.refresh','claimed',now()-interval '3 minutes',now()-interval '3 minutes',1,null,null),
      ('hunts.run','failed',now()-interval '2 minutes',now()-interval '2 minutes',3,now(),'Stored query failed.')`;
}
