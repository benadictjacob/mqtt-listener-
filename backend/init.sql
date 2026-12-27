-- Idempotent schema. Runs on first Postgres boot and again on every API start,
-- so each statement must be safe to repeat against an existing database.
create extension if not exists pgcrypto;

create table if not exists vendors(
  id text primary key default gen_random_uuid()::text,
  name text not null,
  created_at timestamptz not null default now()
);
create table if not exists customers(
  id text primary key default gen_random_uuid()::text,
  vendor_id text not null references vendors(id),
  name text not null,
  created_at timestamptz not null default now()
);
create table if not exists app_users(
  id text primary key default gen_random_uuid()::text,
  email text unique not null,
  password_hash text not null,
  full_name text not null,
  role text not null check(role in('admin','vendor','customer')),
  vendor_id text references vendors(id),
  customer_id text references customers(id),
  created_at timestamptz not null default now()
);
create table if not exists devices(
  id text primary key default gen_random_uuid()::text,
  customer_id text not null references customers(id),
  imei text unique not null,
  name text not null,
  device_type text,
  location text,
  status text not null default 'active',
  last_seen_at timestamptz,
  created_at timestamptz not null default now()
);
create table if not exists device_current_data(
  device_id text primary key references devices(id) on delete cascade,
  received_at timestamptz not null,
  voltage double precision,
  current double precision,
  power double precision,
  soc double precision,
  soh double precision,
  temperature double precision,
  status text,
  raw_data jsonb not null default '{}'
);
create table if not exists telemetry_history(
  id bigserial primary key,
  device_id text not null references devices(id) on delete cascade,
  received_at timestamptz not null,
  payload jsonb not null
);

-- Upgrades for databases created by the first version of this file.
alter table vendors alter column id set default gen_random_uuid()::text;
alter table customers alter column id set default gen_random_uuid()::text;
alter table app_users alter column id set default gen_random_uuid()::text;
alter table devices alter column id set default gen_random_uuid()::text;
alter table vendors add column if not exists code text;
alter table vendors add column if not exists status text not null default 'active';
alter table vendors add column if not exists contact_email text;
alter table customers add column if not exists code text;
alter table customers add column if not exists status text not null default 'active';
alter table customers add column if not exists contact_email text;
alter table app_users add column if not exists must_change_password boolean not null default false;
alter table app_users add column if not exists created_by text references app_users(id);
alter table app_users add column if not exists last_login_at timestamptz;
alter table devices add column if not exists created_by text references app_users(id);
create unique index if not exists vendors_code_key on vendors(code);
create unique index if not exists customers_code_key on customers(code);
create index if not exists customers_vendor_idx on customers(vendor_id);
create index if not exists devices_customer_idx on devices(customer_id);
create index if not exists telemetry_history_device_time_idx on telemetry_history(device_id, received_at desc);
-- Fleet-wide history (fleet power) reads by time across every device.
create index if not exists telemetry_history_time_idx on telemetry_history(received_at);

-- Every vendor "$...*" packet received over raw TCP or MQTT, decoded or not,
-- including packets from IMEIs nobody has registered yet. The module resends
-- unacknowledged packets, so identical bytes are stored once (raw_sha256).
create table if not exists raw_packets(
  id bigserial primary key,
  received_at timestamptz not null default now(),
  transport text not null check(transport in('tcp','mqtt')),
  source text,
  imei text not null,
  packet_type smallint not null,
  crc_ok boolean not null,
  device_id text references devices(id) on delete set null,
  raw bytea not null,
  raw_sha256 text not null unique,
  decoded jsonb
);
create index if not exists raw_packets_time_idx on raw_packets(received_at desc);
create index if not exists raw_packets_imei_idx on raw_packets(imei, received_at desc);

-- Operator actions on a device's alerts. Alerts are worked out from the latest
-- data (BMS fault flags, out-of-range messages), so they have no row of their
-- own: an action is keyed by the device and the alert's key, e.g. 'rack1:fuse'.
-- When an alert clears, its row is removed, so a fault that comes back is
-- unacknowledged and unassigned again.
create table if not exists alert_actions(
  device_id text not null references devices(id) on delete cascade,
  alert_key text not null,
  acknowledged_at timestamptz,
  acknowledged_by text references app_users(id) on delete set null,
  assignee_id text references app_users(id) on delete set null,
  assigned_at timestamptz,
  assigned_by text references app_users(id) on delete set null,
  updated_at timestamptz not null default now(),
  primary key(device_id, alert_key)
);

-- When each alarm started and cleared, written by the API's alarm recorder every minute.
-- While a device is offline its other alarms stay open (their state is unknown, not cleared).
create table if not exists alarm_events (
  id bigserial primary key,
  device_id text not null references devices(id) on delete cascade,
  alert_key text not null,
  kind text not null,
  severity text not null,
  rack int,
  detail jsonb not null default '{}'::jsonb,
  opened_at timestamptz not null,
  closed_at timestamptz,
  acknowledged_at timestamptz,
  acknowledged_by text references app_users(id) on delete set null
);
create unique index if not exists alarm_events_open_idx on alarm_events(device_id, alert_key) where closed_at is null;
create index if not exists alarm_events_opened_idx on alarm_events(opened_at);

-- Rack readings summarised into 15-minute buckets by the API (rollupRacks), for fleet views.
create table if not exists rack_rollup (
  device_id text not null references devices(id) on delete cascade,
  rack int not null,
  t timestamptz not null,
  soc float, kw float, gap float, tmax float, state int, trip boolean not null default false,
  primary key(device_id, rack, t)
);
create index if not exists rack_rollup_t_idx on rack_rollup(t);
