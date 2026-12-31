-- An audit of a public project on GitHub. The engine has checked that the code really comes from there. Everybody can read the report, and serious details wait for the owner.
alter table audit add column repo text;
alter table audit add column repo_id bigint;
alter table audit add column repo_commit text;
alter table audit add column repo_path text;
alter table audit add column opened_at timestamptz;
alter table audit drop constraint public_needs_authority;
alter table audit add constraint public_needs_authority check (visibility = 'private' or authorized or repo_id is not null);
alter table audit add constraint projects_are_public check (repo_id is null or (visibility = 'public' and repo is not null and repo_commit is not null));
create index audit_by_repo on audit (repo_id) where repo_id is not null;
-- Who has shown that a project is theirs, with a file that only the owner can put there.
create table repo_owner (
  account_id uuid not null references account on delete cascade,
  repo_id bigint not null, code text not null, proven_at timestamptz,
  primary key (account_id, repo_id)
);
