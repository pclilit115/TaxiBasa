-- TaxiBasa: Supabase schema
-- Run once in Supabase Dashboard -> SQL Editor.

-- 1. Staff roles: which signed-in account is an admin and which is patrol.
create table if not exists public.staff (
  user_id uuid primary key references auth.users(id) on delete cascade,
  role    text not null check (role in ('admin','patrol')),
  name    text
);
alter table public.staff enable row level security;

create or replace function public.app_role() returns text
language sql stable security definer set search_path = public as $$
  select role from public.staff where user_id = auth.uid()
$$;

drop policy if exists "staff read self" on public.staff;
create policy "staff read self" on public.staff
  for select to authenticated using (user_id = auth.uid());

-- 2. Licenses.
create table if not exists public.licenses (
  id            uuid primary key default gen_random_uuid(),
  seq           bigint generated always as identity unique,
  num           text generated always as ('ԵԵԿ-' || lpad(seq::text, 4, '0')) stored,
  driver        text not null,
  model         text not null,
  plate         text not null,
  vin           text not null check (vin ~ '^[A-HJ-NPR-Z0-9]{17}$'),
  valid_from    date not null,
  valid_to      date not null check (valid_to > valid_from),
  status        text not null default 'active' check (status in ('active','revoked')),
  auto_revoked  boolean not null default false,
  revoked_at    date,
  revoke_reason text,
  issued_by     uuid default auth.uid() references auth.users(id),
  created_at    timestamptz not null default now(),
  updated_at    timestamptz not null default now()
);

-- One active license per car (plate or VIN).
create unique index if not exists licenses_active_plate on public.licenses (plate) where status = 'active';
create unique index if not exists licenses_active_vin   on public.licenses (vin)   where status = 'active';

create or replace function public.touch_updated_at() returns trigger
language plpgsql as $$ begin new.updated_at = now(); return new; end $$;
drop trigger if exists licenses_touch on public.licenses;
create trigger licenses_touch before update on public.licenses
  for each row execute function public.touch_updated_at();

alter table public.licenses enable row level security;

-- Admin and patrol can read; only admin can write. Nobody can delete.
drop policy if exists "staff read licenses" on public.licenses;
create policy "staff read licenses" on public.licenses
  for select to authenticated using (public.app_role() in ('admin','patrol'));

drop policy if exists "admin insert licenses" on public.licenses;
create policy "admin insert licenses" on public.licenses
  for insert to authenticated with check (public.app_role() = 'admin');

drop policy if exists "admin update licenses" on public.licenses;
create policy "admin update licenses" on public.licenses
  for update to authenticated
  using (public.app_role() = 'admin') with check (public.app_role() = 'admin');

-- 3. Auto-revoke expired licenses (Asia/Yerevan date).
create or replace function public.revoke_expired() returns integer
language sql security definer set search_path = public as $$
  with r as (
    update public.licenses
       set status = 'revoked', auto_revoked = true,
           revoked_at = (now() at time zone 'Asia/Yerevan')::date,
           revoke_reason = 'Ավտոմատ չեղարկում՝ գործողության ժամկետը լրացել է։'
     where status = 'active'
       and valid_to < (now() at time zone 'Asia/Yerevan')::date
    returning 1)
  select count(*)::int from r
$$;
revoke all on function public.revoke_expired() from public, anon;
grant execute on function public.revoke_expired() to authenticated;

-- Optional: run it nightly on the server (Dashboard -> Database -> Extensions -> enable pg_cron first).
-- select cron.schedule('taxibasa-revoke-expired', '5 20 * * *', 'select public.revoke_expired()');

-- 4. Live updates for open pages.
do $$ begin
  alter publication supabase_realtime add table public.licenses;
exception when duplicate_object then null; end $$;

-- 5. After creating users in Authentication -> Users, give them roles, e.g.:
-- insert into public.staff (user_id, role, name)
--   select id, 'admin',  'ԵԵԿ-ի ադմինիստրատոր'    from auth.users where email = 'admin@example.am';
-- insert into public.staff (user_id, role, name)
--   select id, 'patrol', 'Պարեկային ծառայություն' from auth.users where email = 'patrol@example.am';
