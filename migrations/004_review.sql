-- The AI review is chosen per audit, because the code then goes to an outside model. "review" holds what the model said, never a proof.
alter table audit add column ai boolean not null default false;
alter table finding add column review jsonb;
create index audit_ai_today on audit (created_at) where ai;
