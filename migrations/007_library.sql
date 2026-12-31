-- The public library. A row means that a person from OpenMark has read this report and let it into the library and the Telegram channel.
-- The words here come from that person and never from a visitor. Reports with the same slug are versions of one project.
create table publication (
  audit_id uuid primary key references audit on delete cascade,
  slug text not null, entry jsonb not null, approved_by text not null, at timestamptz not null default now()
);
create index publication_by_slug on publication (slug);
