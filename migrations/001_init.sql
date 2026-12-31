create table account (id uuid primary key default gen_random_uuid(), name text not null unique, created_at timestamptz not null default now());
create table api_key (
  hash text primary key,
  account_id uuid not null references account on delete cascade,
  role text not null default 'customer' check (role in ('customer', 'reviewer')),
  created_at timestamptz not null default now(), revoked_at timestamptz
);

create table audit (
  id uuid primary key default gen_random_uuid(),
  account_id uuid not null references account on delete cascade,
  name text not null,
  origin text not null check (origin in ('submission', 'benchmark')),
  visibility text not null default 'private' check (visibility in ('private', 'public')),
  authorized boolean not null default false,
  components jsonb,
  status text not null default 'queued' check (status in ('queued', 'running', 'done', 'failed')),
  attempts int not null default 0,
  lease uuid, lease_until timestamptz,
  idempotency_key text, request_hash text not null,
  manifest jsonb, signature text, error text,
  created_at timestamptz not null default now(), finished_at timestamptz,
  unique (account_id, idempotency_key),
  constraint benchmark_stays_private check (origin <> 'benchmark' or visibility = 'private'),
  constraint public_needs_authority check (visibility = 'private' or authorized)
);
create index audit_queue on audit (created_at) where status in ('queued', 'running');
create index audit_by_account on audit (account_id, created_at desc, id desc);

create table audit_file (audit_id uuid not null references audit on delete cascade, path text not null, content text not null, primary key (audit_id, path));

create table component (
  audit_id uuid not null references audit on delete cascade,
  name text not null, type text not null, files int not null,
  assessed boolean not null, level text check (level in ('A', 'B', 'C', 'D')),
  score numeric(5,2) check (score between 0 and 100), withheld text,
  primary key (audit_id, name),
  constraint score_needs_assessment check (score is null or (assessed and level is not null))
);

create table finding (
  id uuid primary key default gen_random_uuid(),
  audit_id uuid not null references audit on delete cascade,
  component text not null,
  rule text not null, title text not null,
  severity text not null check (severity in ('critical', 'high', 'medium', 'low')),
  basis text not null check (basis in ('reproduced', 'tool_and_model', 'tool_only', 'model_only')),
  state text not null check (state in ('candidate', 'reproduced', 'confirmed', 'disputed', 'fixed', 'accepted', 'invalid')),
  path text not null, line int not null, evidence text not null, fix text not null, proof jsonb,
  unique (audit_id, rule, path, line),
  constraint model_alone_max_medium check (basis <> 'model_only' or severity in ('medium', 'low')),
  constraint reproduced_needs_proof check ((basis <> 'reproduced' and state <> 'reproduced') or proof is not null)
);
create table finding_transition (
  id bigint generated always as identity primary key,
  finding_id uuid not null references finding on delete cascade,
  from_state text, to_state text not null, actor text not null, reason text not null, at timestamptz not null default now()
);
create index transition_by_finding on finding_transition (finding_id, id);

create table tool_run (audit_id uuid not null references audit on delete cascade, tool text not null, status text not null check (status in ('done', 'failed', 'skipped')), detail text not null, ms int not null, primary key (audit_id, tool));
-- Rule names and line numbers only, never source code: deleting an audit leaves no code behind.
create table tool_cache (key text primary key, result jsonb not null, created_at timestamptz not null default now());
create table report (audit_id uuid primary key references audit on delete cascade, etag text not null, body jsonb not null);
