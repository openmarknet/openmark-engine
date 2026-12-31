-- One row for each time an audit may have asked the AI, because each time costs money. It names no audit, account or address, and it stays when the audit is deleted.
create table ai_use (at timestamptz not null default now());
create index ai_use_by_time on ai_use (at);
insert into ai_use (at) select created_at from audit where ai and created_at > now() - interval '1 day';
-- Findings that did not fit into the report: how many of each part, severity and basis. They still count in the score.
alter table audit add column left_out jsonb not null default '[]';
