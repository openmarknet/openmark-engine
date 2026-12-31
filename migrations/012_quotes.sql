-- An order can be paid in more than one currency. "price" stays the price in dollars, and every amount that was ever named to the customer is one row here, with the time it holds. A payment only counts for an amount whose time it met.
create table app_quote (
  order_id uuid not null references app_order on delete cascade, currency text not null, amount numeric(78) not null check (amount > 0), made_at timestamptz not null default now(), until timestamptz not null,
  rate numeric(78), primary key (order_id, currency, made_at)
);
insert into app_quote (order_id, currency, amount, made_at, until) select id, currency, price, created_at, pay_until from app_order;
-- What an order was started with. Everything above it is owed back.
alter table app_order drop column currency, add column paid_currency text, add column paid_amount numeric(78);
-- The time of the block, not the time we saw it. So a payment is on time or late, however long our server slept.
alter table app_payment add column at timestamptz;
update app_payment set at = seen_at;
alter table app_chain add column at timestamptz;
