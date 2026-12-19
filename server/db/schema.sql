-- Cosmo Solar Monitor schema.
-- Run as the database owner (see src/migrate.js). Safe to run more than once.
--
-- Security model
-- * Every request runs inside a transaction that does `SET LOCAL ROLE cosmo_app`
--   and sets app.user_id / app.org_id / app.role (see src/db.js).
-- * cosmo_app is not the table owner and has no BYPASSRLS, so the policies below
--   always apply to it.
-- * The API must log in as its own role that is only a member of cosmo_app
--   (see README "ฐานข้อมูล"), never as the owner or a superuser: a superuser
--   connection could switch back out of cosmo_app.
-- * Visibility: owner sees everything; installer sees sites assigned to them;
--   customer_admin and viewer see every site of their own organisation.
-- * app.role values: owner | installer | customer_admin | viewer | system.
--   "system" is only set by server code paths that have no user (login lookup,
--   device ingest, alert job) and never from request input.

create extension if not exists pgcrypto;

do $$ begin
  if not exists (select 1 from pg_roles where rolname = 'cosmo_app') then
    create role cosmo_app nologin;
  end if;
end $$;

create table if not exists orgs (
  id uuid primary key default gen_random_uuid(),
  name text not null check (length(name) between 1 and 200),
  created_at timestamptz not null default now()
);

create table if not exists users (
  id uuid primary key default gen_random_uuid(),
  org_id uuid references orgs(id) on delete cascade,
  email text not null unique check (email = lower(email) and length(email) <= 254),
  name text not null default '' check (length(name) <= 200),
  role text not null check (role in ('owner','installer','customer_admin','viewer')),
  password_hash text not null,
  totp_secret_enc text,
  mfa_enabled boolean not null default false,
  failed_logins int not null default 0,
  locked_until timestamptz,
  disabled boolean not null default false,
  line_user_id text,
  created_at timestamptz not null default now(),
  -- Customer roles always belong to an organisation.
  check (role in ('owner','installer') or org_id is not null)
);

create table if not exists sessions (
  id_hash text primary key,
  user_id uuid not null references users(id) on delete cascade,
  mfa_passed boolean not null default false,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  last_seen timestamptz not null default now(),
  ip text,
  user_agent text
);
create index if not exists sessions_user on sessions(user_id);

create table if not exists invites (
  token_hash text primary key,
  org_id uuid references orgs(id) on delete cascade,
  email text not null,
  role text not null check (role in ('owner','installer','customer_admin','viewer')),
  created_by uuid references users(id) on delete set null,
  expires_at timestamptz not null,
  used_at timestamptz
);

create table if not exists sites (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references orgs(id) on delete cascade,
  name text not null check (length(name) between 1 and 200),
  type text not null default 'home' check (type in ('home','shop','factory')),
  kwp numeric not null check (kwp > 0 and kwp <= 100000),
  battery_kwh numeric not null default 0 check (battery_kwh >= 0),
  rate numeric not null default 4.4 check (rate >= 0),
  export_rate numeric not null default 0 check (export_rate >= 0),
  commissioned date not null default current_date,
  created_at timestamptz not null default now()
);

-- Site location for the overview map (optional).
alter table sites add column if not exists lat double precision check (lat between -90 and 90);
alter table sites add column if not exists lng double precision check (lng between -180 and 180);

create table if not exists site_assignments (
  user_id uuid not null references users(id) on delete cascade,
  site_id uuid not null references sites(id) on delete cascade,
  primary key (user_id, site_id)
);

create table if not exists devices (
  id uuid primary key default gen_random_uuid(),
  site_id uuid not null references sites(id) on delete cascade,
  org_id uuid not null references orgs(id) on delete cascade,
  name text not null check (length(name) between 1 and 100),
  token_hash text not null unique,
  created_at timestamptz not null default now(),
  revoked_at timestamptz,
  last_seen timestamptz,
  last_ip text
);

create table if not exists readings (
  site_id uuid not null references sites(id) on delete cascade,
  org_id uuid not null references orgs(id) on delete cascade,
  device_id uuid references devices(id) on delete set null,
  ts timestamptz not null,
  pv_kw real not null,
  load_kw real not null,
  grid_kw real not null,
  soc real,
  irr real,
  primary key (site_id, ts)
);

create table if not exists alert_settings (
  org_id uuid primary key references orgs(id) on delete cascade,
  pr_min real not null default 75,
  bat_min real not null default 20,
  imp_max real not null default 150,
  silent_minutes int not null default 30 check (silent_minutes between 5 and 1440)
);

create table if not exists alerts (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references orgs(id) on delete cascade,
  site_id uuid not null references sites(id) on delete cascade,
  kind text not null,
  level text not null check (level in ('bad','warn','info')),
  message text not null,
  opened_at timestamptz not null default now(),
  closed_at timestamptz,
  notified_at timestamptz
);
create unique index if not exists alerts_one_open on alerts(site_id, kind) where closed_at is null;

create table if not exists line_link_codes (
  code_hash text primary key,
  user_id uuid not null references users(id) on delete cascade,
  expires_at timestamptz not null
);

create table if not exists audit_log (
  id bigserial primary key,
  at timestamptz not null default now(),
  user_id uuid,
  org_id uuid,
  action text not null,
  target text,
  ip text,
  detail jsonb not null default '{}'::jsonb
);
create index if not exists audit_org_at on audit_log(org_id, at desc);

-- ---------- context helpers ----------
create or replace function app_role() returns text language sql stable as
  $$ select coalesce(current_setting('app.role', true), '') $$;
create or replace function app_org() returns uuid language sql stable as
  $$ select nullif(current_setting('app.org_id', true), '')::uuid $$;
create or replace function app_user() returns uuid language sql stable as
  $$ select nullif(current_setting('app.user_id', true), '')::uuid $$;
create or replace function app_is_global() returns boolean language sql stable as
  $$ select app_role() in ('owner','system') $$;

-- Security definer so the check can read site_assignments without recursing
-- through its own policy. It only answers yes/no for the current context.
create or replace function app_site_visible(sid uuid, sorg uuid) returns boolean
  language sql stable security definer set search_path = public as $$
  select app_is_global()
      or (app_role() = 'installer' and exists (
            select 1 from site_assignments a where a.site_id = sid and a.user_id = app_user()))
      or (sorg = app_org() and app_role() in ('customer_admin','viewer'))
$$;
revoke all on function app_site_visible(uuid, uuid) from public;
grant execute on function app_site_visible(uuid, uuid) to cosmo_app;

-- ---------- row level security ----------
alter table orgs enable row level security;
alter table users enable row level security;
alter table sessions enable row level security;
alter table invites enable row level security;
alter table sites enable row level security;
alter table site_assignments enable row level security;
alter table devices enable row level security;
alter table readings enable row level security;
alter table alert_settings enable row level security;
alter table alerts enable row level security;
alter table line_link_codes enable row level security;
alter table audit_log enable row level security;

drop policy if exists p on orgs;
create policy p on orgs using (app_is_global() or id = app_org());

drop policy if exists p on users;
create policy p on users using (
  app_is_global() or id = app_user() or (app_role() = 'customer_admin' and org_id = app_org()));

drop policy if exists p on sessions;
create policy p on sessions using (app_role() = 'system');

drop policy if exists p on invites;
create policy p on invites using (app_role() = 'system');

drop policy if exists p on line_link_codes;
create policy p on line_link_codes using (app_role() = 'system');

drop policy if exists p on sites;
create policy p on sites using (app_site_visible(id, org_id));

drop policy if exists p on site_assignments;
create policy p on site_assignments using (
  app_is_global() or user_id = app_user()
  or (app_role() = 'customer_admin' and exists (
        select 1 from sites s where s.id = site_id and s.org_id = app_org())));

drop policy if exists p on devices;
create policy p on devices using (app_site_visible(site_id, org_id));

drop policy if exists p on readings;
create policy p on readings using (app_site_visible(site_id, org_id));

drop policy if exists p on alerts;
create policy p on alerts using (app_site_visible(site_id, org_id));

drop policy if exists p on alert_settings;
create policy p on alert_settings using (app_is_global() or org_id = app_org());

-- Anyone may append to the audit log; only owners and customer admins read it.
drop policy if exists p_read on audit_log;
create policy p_read on audit_log for select using (
  app_is_global() or (app_role() = 'customer_admin' and org_id = app_org()));
drop policy if exists p_write on audit_log;
create policy p_write on audit_log for insert with check (true);
-- Only the server's housekeeping (1 year retention) may delete; nobody may edit.
drop policy if exists p_del on audit_log;
create policy p_del on audit_log for delete using (app_role() = 'system' and at < now() - interval '1 year');

grant usage on schema public to cosmo_app;
grant select, insert, update, delete on orgs, users, sessions, invites, sites, site_assignments,
  devices, readings, alert_settings, alerts, line_link_codes to cosmo_app;
grant select, insert, delete on audit_log to cosmo_app;
grant usage on sequence audit_log_id_seq to cosmo_app;
