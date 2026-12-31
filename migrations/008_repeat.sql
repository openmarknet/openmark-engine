-- Attacks that worked, with every call as it was sent, so the next version can be attacked in the same way. Nobody gets to read them: they are in no report and no list.
create table attack (
  audit_id uuid not null references audit on delete cascade,
  n int not null, body jsonb not null,
  primary key (audit_id, n)
);
-- The earlier audit of the same code, named by its owner. Versions of a public project find each other by the project.
alter table audit add column previous_id uuid references audit on delete set null;
