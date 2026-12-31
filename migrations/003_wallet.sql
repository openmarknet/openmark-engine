-- A wallet is an account of the app. A sign-in ends after some days. "app" marks everybody who comes through the app.
alter table account add column wallet text unique check (wallet like '0x%' and length(wallet) = 42);
alter table account add column app boolean generated always as (guest or wallet is not null) stored;
alter table api_key add column expires_at timestamptz;
