-- Visitors of the app without an account. Their code is deleted when the audit ends, their results after some days.
alter table account add column guest boolean not null default false;
alter table audit add column step text;
create index guest_by_age on account (created_at) where guest;
