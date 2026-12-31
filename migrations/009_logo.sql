-- The logo of a project in the library, one for all its versions. It comes from a person at OpenMark, like the words of the entry.
create table project_logo (slug text primary key, png text not null, tag text not null, at timestamptz not null default now());
