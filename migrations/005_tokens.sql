-- What the token test saw: whether a buyer can sell, and what the owner can do. It is empty when the project has no token.
alter table audit add column tokens jsonb not null default '[]';
