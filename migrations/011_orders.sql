-- Paid audits. An order holds the code until the money has arrived, and at most until it runs out. "ref" is a random number: the only thing about an order that stands on the chain.
create table app_order (
  id uuid primary key default gen_random_uuid(), ref text not null unique check (ref like '0x%' and length(ref) = 66),
  account_id uuid references account on delete set null, name text not null, lines int not null, size text not null,
  chain int not null, contract text not null, currency text not null, price numeric(78) not null check (price > 0),
  files jsonb, components jsonb, state text not null default 'open' check (state in ('open', 'paid', 'started', 'done', 'refund', 'back', 'expired')), why text,
  audit_id uuid references audit on delete set null, created_at timestamptz not null default now(), pay_until timestamptz not null, keep_until timestamptz not null, paid_at timestamptz
);
create index app_order_by_account on app_order (account_id, created_at desc);
create index app_order_working on app_order (state) where state in ('open', 'paid', 'started', 'refund');
-- What the contract has reported. One event is one row, however often it is read. Payments for an unknown order are kept too, so no money is overlooked.
create table app_payment (
  chain int not null, tx text not null, log_index int not null, contract text not null, kind text not null check (kind in ('paid', 'back')), ref text not null, payer text not null, currency text not null,
  amount numeric(78) not null, block bigint not null, seen_at timestamptz not null default now(), primary key (chain, tx, log_index)
);
create index app_payment_by_ref on app_payment (ref);
create table app_chain (chain int not null, contract text not null, block bigint not null, primary key (chain, contract));
-- A paid audit does not use up the free places of the others.
alter table audit add column paid boolean not null default false;
