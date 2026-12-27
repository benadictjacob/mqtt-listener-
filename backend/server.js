import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import pg from 'pg';
import nodemailer from 'nodemailer';

const dir = path.dirname(fileURLToPath(import.meta.url));
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error('JWT_SECRET must be set to at least 32 characters.');
  process.exit(1);
}
const WEB_ORIGIN = process.env.WEB_ORIGIN || 'http://localhost:5173';
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });

/* ---------------------------------------------------------------- helpers */

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

const cors = {
  'Access-Control-Allow-Origin': WEB_ORIGIN,
  'Access-Control-Allow-Headers': 'Content-Type, Authorization',
  'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
};

function send(res, status, data) {
  res.writeHead(status, { ...cors, 'Content-Type': 'application/json' });
  res.end(JSON.stringify(data));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk;
      if (raw.length > 64 * 1024) reject(new HttpError(413, 'Request body too large'));
    });
    req.on('end', () => {
      try {
        resolve(JSON.parse(raw || '{}'));
      } catch {
        reject(new HttpError(400, 'Invalid JSON body'));
      }
    });
  });
}

const query = (sql, args = []) => pool.query(sql, args).then((r) => r.rows);

async function transaction(fn) {
  const client = await pool.connect();
  try {
    await client.query('begin');
    const result = await fn((sql, args = []) => client.query(sql, args).then((r) => r.rows));
    await client.query('commit');
    return result;
  } catch (e) {
    await client.query('rollback');
    throw e;
  } finally {
    client.release();
  }
}

function requireText(body, field, label = field, max = 120) {
  const value = typeof body[field] === 'string' ? body[field].trim() : '';
  if (!value) throw new HttpError(400, `${label} is required`);
  if (value.length > max) throw new HttpError(400, `${label} is too long`);
  return value;
}

function optionalText(body, field, max = 120) {
  const value = typeof body[field] === 'string' ? body[field].trim() : '';
  if (value.length > max) throw new HttpError(400, `${field} is too long`);
  return value || null;
}

function requireEmail(body) {
  const email = requireText(body, 'email', 'Email', 254).toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new HttpError(400, 'Email address is not valid');
  return email;
}

// 12 characters from a 54-symbol alphabet without look-alikes (0/O, 1/l/I),
// formatted XXXX-XXXX-XXXX so it can be read out over the phone.
function temporaryPassword() {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789';
  const chars = Array.from(crypto.randomBytes(12), (b) => alphabet[b % alphabet.length]);
  return [0, 4, 8].map((i) => chars.slice(i, i + 4).join('')).join('-');
}

function entityCode(prefix, name) {
  const stem = name.toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 4) || prefix;
  return `${prefix}-${stem}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
}

const isUniqueViolation = (e, constraint) => e.code === '23505' && (!constraint || e.constraint === constraint);

function publicProfile(u) {
  return {
    id: u.id,
    email: u.email,
    full_name: u.full_name,
    role: u.role,
    vendor_id: u.vendor_id,
    customer_id: u.customer_id,
    must_change_password: u.must_change_password,
  };
}

/* Row-level scope for anything that hangs off a customer (alias `c`).
   Returns a SQL fragment and its arguments, numbered from `start`. */
function customerScope(user, start) {
  if (user.role === 'admin') return { sql: 'true', args: [] };
  if (user.role === 'vendor') return { sql: `c.vendor_id = $${start}`, args: [user.vendor_id] };
  return { sql: `c.id = $${start}`, args: [user.customer_id] };
}

function requireRole(user, ...roles) {
  if (!roles.includes(user.role)) throw new HttpError(403, 'You do not have access to this action');
}

/* ------------------------------------------------------- login throttling */

// Five failed attempts per email+address lock that pair out for 15 minutes.
const failedLogins = new Map();
const LOCKOUT_MS = 15 * 60 * 1000;
const MAX_FAILURES = 5;

function checkThrottle(key) {
  const entry = failedLogins.get(key);
  if (entry && entry.count >= MAX_FAILURES && Date.now() - entry.first < LOCKOUT_MS) {
    throw new HttpError(429, 'Too many failed attempts. Try again in 15 minutes.');
  }
}

function recordFailure(key) {
  const entry = failedLogins.get(key);
  if (!entry || Date.now() - entry.first >= LOCKOUT_MS) failedLogins.set(key, { count: 1, first: Date.now() });
  else entry.count += 1;
}

/* ------------------------------------------------------------------ auth */

async function authenticate(req) {
  const token = (req.headers.authorization || '').replace(/^Bearer\s+/, '');
  let claims;
  try {
    claims = jwt.verify(token, JWT_SECRET);
  } catch {
    throw new HttpError(401, 'Session expired or invalid');
  }
  const [user] = await query(
    'select id,email,full_name,role,vendor_id,customer_id,must_change_password,password_hash from app_users where id=$1',
    [claims.sub],
  );
  // Tokens are tied to the password hash, so changing the password signs out old sessions.
  if (!user || claims.pwd !== user.password_hash.slice(-12)) throw new HttpError(401, 'Session expired or invalid');
  return user;
}

const issueToken = (user) =>
  jwt.sign({ sub: user.id, role: user.role, pwd: user.password_hash.slice(-12) }, JWT_SECRET, { expiresIn: '12h' });

async function login(req) {
  const body = await readBody(req);
  const email = String(body.email || '').trim().toLowerCase();
  const password = String(body.password || '');
  // Behind the web proxy every socket is nginx; it passes the visitor in X-Real-IP.
  // Safe to trust because the API port is only published on 127.0.0.1.
  const key = `${email}|${req.headers['x-real-ip'] || req.socket.remoteAddress}`;
  checkThrottle(key);
  const [user] = await query('select * from app_users where email=$1', [email]);
  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    recordFailure(key);
    throw new HttpError(401, 'Invalid email or password');
  }
  failedLogins.delete(key);
  await query('update app_users set last_login_at=now() where id=$1', [user.id]);
  return { access_token: issueToken(user), profile: publicProfile(user) };
}

async function changePassword(req, user) {
  const body = await readBody(req);
  const current = String(body.current_password || '');
  const next = String(body.new_password || '');
  if (!(await bcrypt.compare(current, user.password_hash))) throw new HttpError(400, 'Current password is incorrect');
  if (next.length < 10) throw new HttpError(400, 'New password must be at least 10 characters');
  if (next === current) throw new HttpError(400, 'New password must be different from the current one');
  const hash = await bcrypt.hash(next, 12);
  const [updated] = await query(
    'update app_users set password_hash=$1, must_change_password=false where id=$2 returning *',
    [hash, user.id],
  );
  return { access_token: issueToken(updated), profile: publicProfile(updated) };
}

/* Creates the login for a new vendor or customer inside the caller's transaction. */
/* ------------------------------------------------------------------ mail */

// Optional: without SMTP_HOST the one-time password is only shown in the app.
const mailer = process.env.SMTP_HOST
  ? nodemailer.createTransport({
      host: process.env.SMTP_HOST,
      port: Number(process.env.SMTP_PORT || 587),
      secure: process.env.SMTP_SECURE === 'true',
      auth: process.env.SMTP_USER ? { user: process.env.SMTP_USER, pass: process.env.SMTP_PASSWORD } : undefined,
    })
  : null;

/* Returns whether the mail was accepted; a mail failure never undoes the account,
   because the admin still sees the password on screen. */
async function sendWelcomeEmail({ email, temporary_password, name, role }) {
  if (!mailer) return false;
  const appUrl = process.env.APP_URL || WEB_ORIGIN;
  try {
    await mailer.sendMail({
      from: process.env.MAIL_FROM || 'Shade Energy BMS <no-reply@shade.local>',
      to: email,
      subject: 'Your Shade Energy BMS account',
      text: [
        `Hello ${name},`,
        '',
        `A ${role} account has been created for you on the Shade Energy BMS monitoring platform.`,
        '',
        `Sign in: ${appUrl}/login`,
        `Email: ${email}`,
        `Temporary password: ${temporary_password}`,
        '',
        'You will be asked to choose your own password when you first sign in.',
      ].join('\n'),
    });
    return true;
  } catch (e) {
    console.error(`Welcome email to ${email} failed: ${e.message}`);
    return false;
  }
}

async function createAccount(q, { email, fullName, role, vendorId = null, customerId = null, createdBy }) {
  const password = temporaryPassword();
  const hash = await bcrypt.hash(password, 12);
  try {
    await q(
      `insert into app_users(email,password_hash,full_name,role,vendor_id,customer_id,must_change_password,created_by)
       values($1,$2,$3,$4,$5,$6,true,$7)`,
      [email, hash, fullName, role, vendorId, customerId, createdBy],
    );
  } catch (e) {
    if (isUniqueViolation(e, 'app_users_email_key')) throw new HttpError(409, 'An account with this email already exists');
    throw e;
  }
  return { email, temporary_password: password };
}

/* --------------------------------------------------------------- vendors */

const VENDOR_COLUMNS = `v.id, v.name, v.code, v.status, v.contact_email, v.created_at,
  (select count(*)::int from customers c where c.vendor_id = v.id) as customer_count,
  (select count(*)::int from devices d join customers c on c.id = d.customer_id where c.vendor_id = v.id) as device_count`;

async function listVendors(user) {
  requireRole(user, 'admin');
  return query(`select ${VENDOR_COLUMNS} from vendors v order by v.created_at desc`);
}

async function getVendor(user, id) {
  requireRole(user, 'admin');
  const [vendor] = await query(`select ${VENDOR_COLUMNS} from vendors v where v.id=$1`, [id]);
  if (!vendor) throw new HttpError(404, 'Vendor not found');
  return vendor;
}

async function createVendor(req, user) {
  requireRole(user, 'admin');
  const body = await readBody(req);
  const name = requireText(body, 'name', 'Vendor name');
  const email = requireEmail(body);
  const result = await transaction(async (q) => {
    const [vendor] = await q(
      'insert into vendors(name,code,contact_email) values($1,$2,$3) returning id,name,code,status,contact_email,created_at',
      [name, entityCode('VEN', name), email],
    );
    const credentials = await createAccount(q, { email, fullName: name, role: 'vendor', vendorId: vendor.id, createdBy: user.id });
    return { vendor: { ...vendor, customer_count: 0, device_count: 0 }, credentials };
  });
  // Mail only after the commit, so a rolled-back account is never announced.
  result.credentials.email_sent = await sendWelcomeEmail({ ...result.credentials, name, role: 'vendor' });
  return result;
}

/* ------------------------------------------------------------- customers */

const CUSTOMER_COLUMNS = `c.id, c.vendor_id, c.name, c.code, c.status, c.contact_email, c.created_at,
  v.name as vendor_name, v.code as vendor_code,
  (select count(*)::int from devices d where d.customer_id = c.id) as device_count`;

async function listCustomers(user, params) {
  requireRole(user, 'admin', 'vendor');
  const scope = customerScope(user, 1);
  const args = [...scope.args];
  let sql = `select ${CUSTOMER_COLUMNS} from customers c join vendors v on v.id = c.vendor_id where ${scope.sql}`;
  if (params.get('vendor_id')) {
    args.push(params.get('vendor_id'));
    sql += ` and c.vendor_id = $${args.length}`;
  }
  return query(`${sql} order by c.created_at desc`, args);
}

async function getCustomer(user, id) {
  const scope = customerScope(user, 2);
  const [customer] = await query(
    `select ${CUSTOMER_COLUMNS} from customers c join vendors v on v.id = c.vendor_id where c.id=$1 and ${scope.sql}`,
    [id, ...scope.args],
  );
  if (!customer) throw new HttpError(404, 'Customer not found');
  return customer;
}

async function createCustomer(req, user) {
  requireRole(user, 'admin', 'vendor');
  const body = await readBody(req);
  const name = requireText(body, 'name', 'Customer name');
  const email = requireEmail(body);
  // Vendors always create under themselves; only an admin chooses the vendor.
  const vendorId = user.role === 'vendor' ? user.vendor_id : requireText(body, 'vendor_id', 'Vendor');
  const [vendor] = await query('select id,name,code from vendors where id=$1', [vendorId]);
  if (!vendor) throw new HttpError(400, 'Vendor not found');
  const result = await transaction(async (q) => {
    const [customer] = await q(
      `insert into customers(vendor_id,name,code,contact_email) values($1,$2,$3,$4)
       returning id,vendor_id,name,code,status,contact_email,created_at`,
      [vendorId, name, entityCode('CUST', name), email],
    );
    const credentials = await createAccount(q, {
      email,
      fullName: name,
      role: 'customer',
      vendorId,
      customerId: customer.id,
      createdBy: user.id,
    });
    return {
      customer: { ...customer, vendor_name: vendor.name, vendor_code: vendor.code, device_count: 0 },
      credentials,
    };
  });
  result.credentials.email_sent = await sendWelcomeEmail({ ...result.credentials, name, role: 'customer' });
  return result;
}

/* --------------------------------------------------------------- devices */

/* position: the last location the gateway's LTE module sent (raw_data.lte),
   for the site map; null until a message with numeric lat/lon arrives. */
const DEVICE_COLUMNS = `d.id, d.customer_id, d.imei, d.imei as device_identifier, d.name, d.device_type,
  d.location, d.status, d.last_seen_at, d.created_at, c.name as customer_name, c.vendor_id,
  (select v.name from vendors v where v.id = c.vendor_id) as vendor_name,
  (select case when jsonb_typeof(cd.raw_data->'lte'->'lat') = 'number' and jsonb_typeof(cd.raw_data->'lte'->'lon') = 'number'
     then jsonb_build_object(
       'lat', cd.raw_data->'lte'->'lat', 'lon', cd.raw_data->'lte'->'lon',
       'gps_fix', cd.raw_data->'lte'->'gps_fix', 'satellites', cd.raw_data->'lte'->'satellites',
       'signal', cd.raw_data->'lte'->'signal', 'operator', cd.raw_data->'lte'->'operator',
       'time_utc', cd.raw_data->'lte'->'time_utc') end
   from device_current_data cd where cd.device_id = d.id) as position`;

async function listDevices(user, params) {
  const scope = customerScope(user, 1);
  const args = [...scope.args];
  let sql = `select ${DEVICE_COLUMNS} from devices d join customers c on c.id = d.customer_id where ${scope.sql}`;
  if (params.get('customer_id')) {
    args.push(params.get('customer_id'));
    sql += ` and d.customer_id = $${args.length}`;
  }
  return query(`${sql} order by d.created_at desc`, args);
}

async function getDevice(user, id) {
  const scope = customerScope(user, 2);
  const [device] = await query(
    `select ${DEVICE_COLUMNS} from devices d join customers c on c.id = d.customer_id where d.id=$1 and ${scope.sql}`,
    [id, ...scope.args],
  );
  if (!device) throw new HttpError(404, 'Device not found');
  return device;
}

async function createDevice(req, user) {
  requireRole(user, 'admin', 'vendor', 'customer');
  const body = await readBody(req);
  const name = requireText(body, 'name', 'Device name');
  const imei = requireText(body, 'imei', 'IMEI', 20).replace(/\s/g, '');
  if (!/^\d{15}$/.test(imei)) throw new HttpError(400, 'IMEI must be exactly 15 digits');
  // Customers always register to themselves; admins and vendors choose the customer,
  // and a vendor only among its own customers.
  const customerId = user.role === 'customer' ? user.customer_id : requireText(body, 'customer_id', 'Customer');
  const [customer] = await query('select id,name,vendor_id from customers where id=$1', [customerId]);
  if (!customer || (user.role === 'vendor' && customer.vendor_id !== user.vendor_id)) {
    throw new HttpError(400, 'Customer not found');
  }
  try {
    const [device] = await query(
      `insert into devices(customer_id,imei,name,device_type,location,created_by) values($1,$2,$3,$4,$5,$6)
       returning id,customer_id,imei,imei as device_identifier,name,device_type,location,status,last_seen_at,created_at`,
      [customerId, imei, name, optionalText(body, 'device_type'), optionalText(body, 'location'), user.id],
    );
    return { ...device, customer_name: customer.name, vendor_id: customer.vendor_id };
  } catch (e) {
    if (isUniqueViolation(e, 'devices_imei_key')) throw new HttpError(409, 'A device with this IMEI is already registered');
    throw e;
  }
}

async function latestTelemetry(user, id) {
  await getDevice(user, id);
  const [row] = await query('select * from device_current_data where device_id=$1', [id]);
  if (!row) throw new HttpError(404, 'No telemetry received yet');
  return row;
}

/* Most recent readings, oldest first, for charting. */
async function telemetryHistory(user, id, params) {
  await getDevice(user, id);
  const limit = Math.min(Math.max(parseInt(params.get('limit'), 10) || 120, 1), 1000);
  return query(
    `select * from (
       select received_at,
         (payload->'telemetry'->>'voltage')::float8 as voltage,
         (payload->'telemetry'->>'current')::float8 as current,
         (payload->'telemetry'->>'power')::float8 as power,
         (payload->'telemetry'->>'soc')::float8 as soc,
         (payload->'telemetry'->>'soh')::float8 as soh,
         (payload->'telemetry'->>'temperature')::float8 as temperature
       from telemetry_history where device_id=$1 and payload ? 'telemetry'  -- battery readings only, not LTE/CAN packets
       order by received_at desc limit $2
     ) recent order by received_at`,
    [id, limit],
  );
}

/** Every stored BMS CAN frame of a device, oldest first, from the newest `limit`
    CAN messages: one row per frame with its rack, message, values and whether it
    passed the range checks. The device page plots each rack from these. */
async function rackHistory(user, id, params) {
  await getDevice(user, id);
  const limit = Math.min(Math.max(parseInt(params.get('limit'), 10) || 500, 1), 5000);
  return query(
    `select h.received_at, f->>'time_utc' as time_utc, (f->>'rack')::int as rack, f->>'message' as message,
       f->>'can_id' as can_id, coalesce((f->>'valid')::boolean, false) as valid, f->'signals' as signals
     from (
       select received_at, payload from telemetry_history
       where device_id=$1 and payload->>'packet'='can'
       order by received_at desc limit $2
     ) h, jsonb_array_elements(h.payload->'can') f
     where f->>'message' is not null
     order by h.received_at, f->>'time_utc'`,
    [id, limit],
  );
}

/* --------------------------------------------------------------- overview */

// A device is online if it reported within this window: the LTE module reports every
// ~12-13 minutes. Matches the frontend's ONLINE_WINDOW_MS.
const ONLINE_WINDOW = "interval '20 minutes'";
// Readings that put an online device into "needs attention".
const HIGH_TEMPERATURE_C = 45;
const LOW_SOC_PCT = 15;

/* --------------------------------------------------------- alert actions */

const ALERT_KEY = /^[A-Za-z0-9_.:-]{1,80}$/;
const ACTION_COLUMNS = `a.alert_key, a.acknowledged_at, a.assignee_id, a.assigned_at, a.updated_at,
  (select full_name from app_users u where u.id = a.acknowledged_by) as acknowledged_by_name,
  (select full_name from app_users u where u.id = a.assignee_id) as assignee_name`;

/* Everyone who can see the device: admins, the vendor's users and the customer's users. */
async function assignees(user, id) {
  const device = await getDevice(user, id);
  return query(
    `select id, full_name, role from app_users
      where role = 'admin' or (role = 'vendor' and vendor_id = $1) or (role = 'customer' and customer_id = $2)
      order by case role when 'customer' then 0 when 'vendor' then 1 else 2 end, full_name`,
    [device.vendor_id, device.customer_id],
  );
}

/* ------------------------------------------------------- fleet history */

// Days are counted in India time: the fleet is in India.
const FLEET_TZ = 'Asia/Kolkata';
const POWER_RANGES = { 1: '2 minutes', 6: '5 minutes', 24: '15 minutes' };

/* Fleet power over the last 1, 6 or 24 hours, in kW: positive charging, negative
   discharging. Per rack, power is pack voltage × |current| from Rack Status 1,
   signed by the state in the same message's Rack Faults 1 (the BMS current sign
   is not documented). Racks are averaged within each bucket, then summed. */
async function fleetPower(user, params) {
  const hours = [1, 6, 24].includes(Number(params.get('hours'))) ? Number(params.get('hours')) : 24;
  const scope = customerScope(user, 2);
  return query(
    `with el as (
       -- Only the numbers needed, not the whole signals object: sorting that is the slow part.
       select h.device_id, h.received_at, (f->>'rack')::int as rack, f->>'message' as msg,
         coalesce((f->>'valid')::boolean, false) as valid,
         (f->'signals'->>'pack_voltage')::float * abs((f->'signals'->>'rack_current')::float) / 1000 as kw,
         (f->'signals'->>'state')::int as state
       from telemetry_history h
       join devices d on d.id = h.device_id join customers c on c.id = d.customer_id
       cross join lateral jsonb_array_elements(h.payload->'can') f
       where ${scope.sql} and h.payload->>'packet' = 'can' and h.received_at > now() - make_interval(hours => $1)
         and f->>'message' in ('Rack Status 1', 'Rack Faults 1')
     ), per as (
       select device_id, received_at, rack,
         max(case when msg = 'Rack Status 1' and valid then kw end) as kw,
         max(case when msg = 'Rack Faults 1' then state end) as state
       from el group by device_id, received_at, rack
     ), b as (
       select date_bin('${POWER_RANGES[hours]}'::interval, received_at, timestamptz '2000-01-01') as t, device_id, rack,
         avg(kw * case state when 1 then 1 when 2 then -1 else 0 end) as kw
       from per where kw is not null group by 1, 2, 3
     )
     select t, round(sum(kw)::numeric, 1)::float as kw, count(distinct device_id)::int as devices, count(*)::int as racks
     from b group by t order by t`,
    [hours, ...scope.args],
  );
}

/* For each device the caller can see, how many hours of each of the last 14 days
   (India time) it sent at least one message in. */
async function reporting(user) {
  const scope = customerScope(user, 1);
  const devices = await query(
    `select d.id, d.name, d.created_at, d.last_seen_at from devices d join customers c on c.id = d.customer_id
     where ${scope.sql} order by d.name`,
    scope.args,
  );
  const rows = await query(
    `select th.device_id, (th.received_at at time zone '${FLEET_TZ}')::date::text as day,
       count(distinct date_trunc('hour', th.received_at))::int as hours
     from telemetry_history th join devices d on d.id = th.device_id join customers c on c.id = d.customer_id
     where ${scope.sql} and th.received_at >= ((now() at time zone '${FLEET_TZ}')::date - 13) at time zone '${FLEET_TZ}'
     group by 1, 2`,
    scope.args,
  );
  const [{ today, hour }] = await query(
    `select (now() at time zone '${FLEET_TZ}')::date::text as today, extract(hour from now() at time zone '${FLEET_TZ}')::int as hour`,
  );
  const days = Array.from({ length: 14 }, (_, i) => {
    const t = new Date(`${today}T00:00:00Z`);
    t.setUTCDate(t.getUTCDate() - 13 + i);
    return t.toISOString().slice(0, 10);
  });
  const got = new Map(rows.map((r) => [`${r.device_id}|${r.day}`, r.hours]));
  return {
    days,
    hours_today: hour + 1,
    devices: devices.map((d) => ({ ...d, hours: days.map((day) => got.get(`${d.id}|${day}`) ?? 0) })),
  };
}

/* ---------------------------------------------------------------- alarms */

// Rack Faults 1 bits, as decoded into each frame's signals. The names, reasons and
// next steps live in the web app (canRacks.ts); the server only says which are set.
const FAULT_KEYS = [
  'over_voltage', 'under_voltage', 'charge_over_temp', 'discharge_over_temp', 'charge_under_temp',
  'discharge_under_temp', 'discharge_over_current_slow', 'discharge_over_current_fast',
  'charge_over_current_slow', 'charge_over_current_fast', 'positive_contactor_weld',
  'negative_contactor_weld', 'fuse', 'manual_rotary_switch', 'precharge', 'insulation_negative',
  'insulation_positive', 'bmu_comm_fault', 'bmu_comm_warning', 'csm_comm_fault', 'csm_comm_warning',
];
const WARNING_FAULTS = new Set(['bmu_comm_warning', 'csm_comm_warning']);

/* Same as alertKey() in the web app, so both name an alarm the same way. */
const alarmKey = (...parts) => parts.join(':').replace(/[^A-Za-z0-9_.:-]/g, '_').slice(0, 80);
const canTime = (t) => (t ? `${String(t).replace(' ', 'T')}Z` : null);

/* ---------------------------------------------------------- fleet racks */

/* Every device the caller can see, with its latest per-rack CAN messages
   (decoded into racks by the web app, as on the device page). */
async function fleetRacks(user) {
  const scope = customerScope(user, 1);
  return query(
    `select d.id, d.name, d.location, d.last_seen_at, d.customer_id, c.name as customer_name, c.vendor_id,
       d.last_seen_at > now() - ${ONLINE_WINDOW} as online, cd.raw_data->'can' as can
     from devices d join customers c on c.id = d.customer_id left join device_current_data cd on cd.device_id = d.id
     where ${scope.sql} order by c.name, d.name`,
    scope.args,
  );
}

const TRIP_SQL = FAULT_KEYS.filter((k) => !WARNING_FAULTS.has(k))
  .map((k) => `coalesce((s->>'${k}')::boolean, false)`).join(' or ');
const ROLLUP_DAYS = 7;
const ROLLUP_CHUNK_HOURS = 6;
const ROLLUP_MS = 60_000;
let rolling = false;

/* Summarise the stored rack CAN messages into 15-minute buckets (rack_rollup), so
   fleet views never unpack every message. Each run recomputes from the newest
   bucket already summarised (it may have been partial) up to now, in chunks; the
   first run fills the last 7 days. Per bucket: mean charge, mean power signed by
   the Rack Faults 1 state, widest cell gap (highest minus lowest cell voltage, mV),
   hottest cell, the most common state, and whether a protection fault was set.
   Only messages that passed the range checks give readings. */
async function rollupRacks() {
  if (rolling) return;
  rolling = true;
  try {
    const [{ start }] = await query(
      `select greatest(coalesce(max(t), now() - interval '${ROLLUP_DAYS} days'), now() - interval '${ROLLUP_DAYS} days') as start from rack_rollup`,
    );
    for (let from = new Date(start); from < new Date(); from = new Date(from.getTime() + ROLLUP_CHUNK_HOURS * 3600e3)) {
      const to = new Date(Math.min(Date.now() + 60e3, from.getTime() + ROLLUP_CHUNK_HOURS * 3600e3));
      await query(
        `insert into rack_rollup(device_id, rack, t, soc, kw, gap, tmax, state, trip)
         with el as (
           select h.device_id, h.received_at, (f->>'rack')::int as rack, f->>'message' as msg,
             coalesce((f->>'valid')::boolean, false) as valid, f->'signals' as s
           from telemetry_history h cross join lateral jsonb_array_elements(h.payload->'can') f
           where h.payload->>'packet' = 'can' and h.received_at >= date_bin('15 minutes', $1::timestamptz, timestamptz '2000-01-01')
             and h.received_at < $2 and f->>'message' in ('Rack Status 1', 'Rack Status 4', 'Rack Status 5', 'Rack Faults 1')
         ), per as (
           select device_id, received_at, rack,
             max(case when msg = 'Rack Status 1' and valid then (s->>'soc')::float end) as soc,
             max(case when msg = 'Rack Status 1' and valid then (s->>'pack_voltage')::float * abs((s->>'rack_current')::float) / 1000 end) as kw,
             max(case when msg = 'Rack Status 4' and valid then ((s->>'max_cell_voltage')::float - (s->>'min_cell_voltage')::float) * 1000 end) as gap,
             max(case when msg = 'Rack Status 5' and valid then (s->>'max_cell_temp')::float end) as tmax,
             max(case when msg = 'Rack Faults 1' then (s->>'state')::int end) as state,
             bool_or(case when msg = 'Rack Faults 1' and valid then (${TRIP_SQL}) end) as trip
           from el group by device_id, received_at, rack
         )
         select device_id, rack, date_bin('15 minutes', received_at, timestamptz '2000-01-01') as t,
           avg(soc), avg(kw * case state when 1 then 1 when 2 then -1 else 0 end), max(gap), max(tmax),
           mode() within group (order by state), coalesce(bool_or(trip), false)
         from per group by 1, 2, 3
         on conflict (device_id, rack, t) do update set soc = excluded.soc, kw = excluded.kw, gap = excluded.gap,
           tmax = excluded.tmax, state = excluded.state, trip = excluded.trip`,
        [from, to],
      );
    }
    await query(`delete from rack_rollup where t < now() - interval '${ROLLUP_DAYS + 1} days'`);
  } catch (e) {
    console.error('rack rollup:', e.message);
  } finally {
    rolling = false;
  }
}

/* Per rack, from the rollup: 15-minute buckets over 24 h, or hourly over 7 days. */
async function fleetRackHistory(user, params) {
  const hours = Number(params.get('hours')) === 168 ? 168 : 24;
  const scope = customerScope(user, 2);
  const bucket = hours === 168 ? '1 hour' : '15 minutes';
  const rows = await query(
    `select date_bin('${bucket}'::interval, r.t, timestamptz '2000-01-01') as t, r.device_id, r.rack,
       round(avg(r.soc)::numeric, 1)::float as soc, round(avg(r.kw)::numeric, 1)::float as kw,
       round(max(r.gap)::numeric, 0)::float as gap, round(max(r.tmax)::numeric, 1)::float as tmax,
       mode() within group (order by r.state) as state, bool_or(r.trip) as trip
     from rack_rollup r join devices d on d.id = r.device_id join customers c on c.id = d.customer_id
     where ${scope.sql} and r.t > now() - make_interval(hours => $1)
     group by 1, 2, 3 order by 1`,
    [hours, ...scope.args],
  );
  return { hours, bucket_minutes: hours === 168 ? 60 : 15, rows };
}

/* Every alarm active on one device now, from its latest data. Each has a stable key
   while it stays active, so acknowledgements and assignments can hang off it. */
function deviceAlarms(d) {
  const base = {
    device_id: d.id, device_name: d.name, customer_id: d.customer_id, vendor_id: d.vendor_id,
    customer_name: d.customer_name, location: d.location, imei: d.imei,
  };
  const out = [];
  if (!d.last_seen_at) {
    out.push({ ...base, key: 'device:never', kind: 'never', severity: 'info', rack: null, at: d.created_at });
    return out;
  }
  // An offline device raises one alarm: its rack readings are last known, shown on its page, not alarms.
  if (!d.online) {
    out.push({ ...base, key: 'device:offline', kind: 'offline', severity: 'fault', rack: null, at: d.last_seen_at });
    return out;
  }
  const can = d.can && typeof d.can === 'object' ? d.can : {};
  for (const rack of Object.keys(can).filter((k) => /^\d+$/.test(k)).sort((a, b) => a - b)) {
    const messages = can[rack] || {};
    const f1 = messages['Rack Faults 1'];
    if (f1?.signals) {
      for (const fault of FAULT_KEYS.filter((k) => f1.signals[k] === true)) {
        out.push({ ...base, key: alarmKey(`rack${rack}`, fault), kind: 'bms', fault, valid: f1.valid !== false,
          severity: WARNING_FAULTS.has(fault) ? 'warning' : 'fault', rack: Number(rack), at: canTime(f1.time_utc) ?? d.last_seen_at });
      }
    }
    for (const [name, f] of Object.entries(messages)) {
      if (!f || f.valid !== false) continue;
      const bad = [...new Set(Array.isArray(f.invalid) ? f.invalid : [])];
      out.push({ ...base, key: alarmKey(`rack${rack}`, 'range', f.can_id), kind: 'range', severity: 'warning', rack: Number(rack),
        message: name, values: bad.map((k) => `${k.replace(/_/g, ' ')} ${f.signals?.[k]}`).join(', '), at: canTime(f.time_utc) ?? d.last_seen_at });
    }
  }
  if (d.temperature != null && d.temperature >= HIGH_TEMPERATURE_C) {
    out.push({ ...base, key: 'device:hot', kind: 'hot', severity: 'warning', rack: null, value: d.temperature, limit: HIGH_TEMPERATURE_C, at: d.last_seen_at });
  }
  if (d.soc != null && d.soc <= LOW_SOC_PCT) {
    out.push({ ...base, key: 'device:low_soc', kind: 'low_soc', severity: 'warning', rack: null, value: d.soc, limit: LOW_SOC_PCT, at: d.last_seen_at });
  }
  return out;
}

/* The caller's active alarms, each with its acknowledgement and assignment, most
   urgent first: unacknowledged before acknowledged, faults before warnings, newest first.
   Actions on alarms that have cleared are removed, so a returning alarm starts fresh. */
async function listAlarms(user, params) {
  const scope = customerScope(user, 1);
  const args = [...scope.args];
  let where = scope.sql;
  if (params.get('device_id')) {
    args.push(params.get('device_id'));
    where += ` and d.id = $${args.length}`;
  }
  const rows = await query(
    `select d.id, d.name, d.imei, d.location, d.last_seen_at, d.created_at, c.name as customer_name,
       d.customer_id, c.vendor_id,
       cd.temperature, cd.soc, cd.raw_data->'can' as can, d.last_seen_at > now() - ${ONLINE_WINDOW} as online
     from devices d join customers c on c.id = d.customer_id left join device_current_data cd on cd.device_id = d.id
     where ${where}`,
    args,
  );
  if (params.get('device_id') && !rows.length) throw new HttpError(404, 'Device not found');
  const alarms = rows.flatMap(deviceAlarms);
  const ids = rows.map((r) => r.id);
  if (ids.length) {
    await query(
      `delete from alert_actions where device_id = any($1::text[]) and not (device_id || '|' || alert_key = any($2::text[]))`,
      [ids, alarms.map((a) => `${a.device_id}|${a.key}`)],
    );
  }
  const actions = ids.length
    ? await query(`select a.device_id, ${ACTION_COLUMNS} from alert_actions a where a.device_id = any($1::text[])`, [ids])
    : [];
  const byKey = new Map(actions.map((a) => [`${a.device_id}|${a.alert_key}`, a]));
  const rank = { fault: 0, warning: 1, info: 2 };
  return alarms
    .map((a) => {
      const act = byKey.get(`${a.device_id}|${a.key}`);
      return {
        ...a,
        acknowledged_at: act?.acknowledged_at ?? null,
        acknowledged_by_name: act?.acknowledged_by_name ?? null,
        assignee_id: act?.assignee_id ?? null,
        assignee_name: act?.assignee_name ?? null,
        assigned_at: act?.assigned_at ?? null,
      };
    })
    .sort((a, b) => !!a.acknowledged_at - !!b.acknowledged_at || rank[a.severity] - rank[b.severity] || new Date(b.at) - new Date(a.at));
}

/* ---------------------------------------------------------- alarm history */

const ALARM_RECORD_MS = 60_000;
let recording = false;

/* Every minute: open an alarm_events row for each alarm that has just become active
   and close the rows of alarms that have cleared, copying who acknowledged them.
   While a device is offline only its offline alarm changes; its rack alarms are
   unknown, not cleared. Never-connected devices are not recorded. */
async function recordAlarms() {
  if (recording) return;
  recording = true;
  try {
    const rows = await query(
      `select d.id, d.name, d.imei, d.location, d.last_seen_at, d.created_at, c.name as customer_name,
         d.customer_id, c.vendor_id,
         cd.temperature, cd.soc, cd.raw_data->'can' as can, d.last_seen_at > now() - ${ONLINE_WINDOW} as online
       from devices d join customers c on c.id = d.customer_id left join device_current_data cd on cd.device_id = d.id`,
    );
    const open = await query('select id, device_id, alert_key from alarm_events where closed_at is null');
    const isOpen = new Set(open.map((o) => `${o.device_id}|${o.alert_key}`));
    const active = new Set();
    const offline = new Set(rows.filter((d) => d.last_seen_at && !d.online).map((d) => d.id));
    for (const d of rows) {
      for (const a of deviceAlarms(d)) {
        if (a.kind === 'never') continue;
        const id = `${d.id}|${a.key}`;
        active.add(id);
        if (isOpen.has(id)) continue;
        const detail = Object.fromEntries(['fault', 'valid', 'message', 'values', 'value', 'limit'].filter((k) => a[k] !== undefined).map((k) => [k, a[k]]));
        await query(
          `insert into alarm_events(device_id, alert_key, kind, severity, rack, detail, opened_at)
           values($1, $2, $3, $4, $5, $6, case when $3 = 'offline' then $7::timestamptz + ${ONLINE_WINDOW} else now() end)
           on conflict do nothing`,
          [d.id, a.key, a.kind, a.severity, a.rack, JSON.stringify(detail), d.last_seen_at],
        );
      }
    }
    const done = open.filter((o) => !active.has(`${o.device_id}|${o.alert_key}`) && !(offline.has(o.device_id) && o.alert_key !== 'device:offline'));
    if (done.length) {
      await query(
        `update alarm_events e set closed_at = now(), acknowledged_at = a.acknowledged_at, acknowledged_by = a.acknowledged_by
         from (select e2.id, x.acknowledged_at, x.acknowledged_by from alarm_events e2
               left join alert_actions x on x.device_id = e2.device_id and x.alert_key = e2.alert_key
               where e2.id = any($1::bigint[])) a
         where e.id = a.id`,
        [done.map((o) => o.id)],
      );
    }
  } catch (e) {
    console.error('alarm recorder:', e.message);
  } finally {
    recording = false;
  }
}

/* Alarms active at any time in the last N days (default 7, at most 30), newest first. */
async function alarmHistory(user, params) {
  const days = Math.min(30, Math.max(1, Number(params.get('days')) || 7));
  const scope = customerScope(user, 2);
  const args = [days, ...scope.args];
  let where = scope.sql;
  if (params.get('device_id')) {
    args.push(params.get('device_id'));
    where += ` and d.id = $${args.length}`;
  }
  return query(
    `select e.id::text, e.device_id, d.name as device_name, d.customer_id, c.vendor_id, c.name as customer_name, d.location, d.imei,
       e.alert_key as key, e.kind, e.severity, e.rack, e.detail, e.opened_at, e.closed_at,
       e.acknowledged_at, u.full_name as acknowledged_by_name
     from alarm_events e join devices d on d.id = e.device_id join customers c on c.id = d.customer_id
     left join app_users u on u.id = e.acknowledged_by
     where ${where} and (e.closed_at is null or e.closed_at > now() - make_interval(days => $1))
     order by e.opened_at desc limit 2000`,
    args,
  );
}

/* Acknowledge (or un-acknowledge) an alert and/or set who it is assigned to. */
async function updateAlertAction(req, user, id) {
  await getDevice(user, id);
  const body = await readBody(req);
  const key = typeof body.key === 'string' ? body.key : '';
  if (!ALERT_KEY.test(key)) throw new HttpError(400, 'Alert key is invalid');
  const ack = 'acknowledged' in body ? Boolean(body.acknowledged) : undefined;
  const assign = 'assignee_id' in body;
  if (ack === undefined && !assign) throw new HttpError(400, 'Nothing to change');
  let assignee = null;
  if (assign && body.assignee_id !== null) {
    if (typeof body.assignee_id !== 'string') throw new HttpError(400, 'Assignee is invalid');
    if (!(await assignees(user, id)).some((u) => u.id === body.assignee_id)) {
      throw new HttpError(400, 'That person cannot see this device');
    }
    assignee = body.assignee_id;
  }
  await query(
    `insert into alert_actions(device_id, alert_key, acknowledged_at, acknowledged_by, assignee_id, assigned_at, assigned_by)
     values($1, $2,
       case when $3::boolean then now() end, case when $3::boolean then $4 end,
       case when $5::boolean then $6 end, case when $5::boolean and $6::text is not null then now() end, case when $5::boolean then $4 end)
     on conflict(device_id, alert_key) do update set
       acknowledged_at = case when $3::boolean is null then alert_actions.acknowledged_at when $3 then coalesce(alert_actions.acknowledged_at, now()) end,
       acknowledged_by = case when $3::boolean is null then alert_actions.acknowledged_by when $3 then coalesce(alert_actions.acknowledged_by, $4) end,
       assignee_id = case when $5::boolean then $6 else alert_actions.assignee_id end,
       assigned_at = case when not $5::boolean then alert_actions.assigned_at when $6::text is null then null
                          when alert_actions.assignee_id is distinct from $6 then now() else alert_actions.assigned_at end,
       assigned_by = case when $5::boolean then $4 else alert_actions.assigned_by end,
       updated_at = now()`,
    [id, key, ack ?? null, user.id, assign, assignee],
  );
  const [row] = await query(`select ${ACTION_COLUMNS} from alert_actions a where a.device_id = $1 and a.alert_key = $2`, [id, key]);
  return row;
}

/* Dashboard figures for whatever the caller can see: the whole fleet for an
   admin, a vendor's customers, or a customer's own devices. */
async function overview(user) {
  const scope = customerScope(user, 1);
  const scoped = `select d.*, c.name as customer_name from devices d join customers c on c.id = d.customer_id where ${scope.sql}`;

  const [counts] = await query(
    `with scoped as (${scoped})
     select
       (select count(*)::int from customers c where ${scope.sql}) as customers,
       (select count(*)::int from scoped) as devices,
       (select count(*)::int from scoped where last_seen_at > now() - ${ONLINE_WINDOW}) as online,
       (select count(*)::int from scoped where last_seen_at is null) as never_reported,
       (select count(*)::int from scoped s join device_current_data cd on cd.device_id = s.id
         where s.last_seen_at > now() - ${ONLINE_WINDOW}
           and (cd.temperature >= ${HIGH_TEMPERATURE_C} or cd.soc <= ${LOW_SOC_PCT})) as attention,
       (select max(last_seen_at) from scoped) as last_ingest_at`,
    scope.args,
  );
  if (user.role === 'admin') {
    counts.vendors = (await query('select count(*)::int as n from vendors'))[0].n;
  }

  // Battery condition across devices that are reporting now; null when none are.
  const [fleet] = await query(
    `with scoped as (${scoped})
     select avg(cd.soc) as avg_soc, avg(cd.soh) as avg_soh, sum(cd.current) as total_current,
       max(cd.temperature) as max_temperature,
       (array_agg(s.name order by cd.temperature desc nulls last))[1] as warmest_device
     from scoped s join device_current_data cd on cd.device_id = s.id
     where s.last_seen_at > now() - ${ONLINE_WINDOW}`,
    scope.args,
  );

  // Share of registered devices that sent at least one message each day.
  const availability = await query(
    `with scoped as (${scoped}),
       days as (select generate_series(current_date - 13, current_date, interval '1 day')::date as day)
     select day,
       (select count(*)::int from scoped s where s.created_at::date <= day) as registered,
       (select count(distinct th.device_id)::int from telemetry_history th join scoped s on s.id = th.device_id
         where th.received_at >= day and th.received_at < day + 1) as reported
     from days order by day`,
    scope.args,
  );

  const accountScope =
    user.role === 'admin' ? 'true' : user.role === 'vendor' ? 'au.vendor_id = $1' : 'au.customer_id = $1';
  const accounts = await query(
    `select au.role as kind, au.full_name as name, au.created_at as at, cu.full_name as actor
     from app_users au left join app_users cu on cu.id = au.created_by
     where au.role <> 'admin' and ${accountScope} order by au.created_at desc limit 10`,
    scope.args,
  );
  const registrations = await query(
    `with scoped as (${scoped})
     select 'device' as kind, s.name, s.created_at as at, cu.full_name as actor, s.customer_name, s.imei
     from scoped s left join app_users cu on cu.id = s.created_by order by s.created_at desc limit 10`,
    scope.args,
  );
  const activity = [...accounts, ...registrations]
    .sort((a, b) => new Date(b.at) - new Date(a.at))
    .slice(0, 8);

  const alertRows = await query(
    `with scoped as (${scoped})
     select s.id, s.name, s.imei, s.customer_name, s.location, s.last_seen_at, s.created_at,
       cd.temperature, cd.soc, cd.status, cd.raw_data->'bms_faults' as bms_faults, cd.raw_data->'bms_rack_faults' as bms_rack_faults,
       cd.raw_data->'can' as can,
       s.last_seen_at > now() - ${ONLINE_WINDOW} as online
     from scoped s left join device_current_data cd on cd.device_id = s.id`,
    scope.args,
  );
  const alerts = [];
  for (const d of alertRows) {
    const source = [d.customer_name, d.location].filter(Boolean).join(' · ');
    // Every alert names the device it belongs to, and the rack and device-page tab
    // that explain it, so the dashboards can open it directly.
    const link = (tab, rack = null) => ({ device_id: d.id, tab, rack });
    // A rack whose latest CAN message has values outside the plausible ranges is
    // shown on the device page as sent, and flagged here whether or not the
    // device is still online: the BMS (or its test tool) is sending bad data.
    for (const r of outOfRangeRacks(d.can)) {
      alerts.push({ type: 'warning', message: `${d.name} rack ${r.rack + 1} sent out-of-range BMS data (${r.messages.length} message${r.messages.length === 1 ? '' : 's'})`,
        at: r.at, source, code: d.imei, ...link('racks', r.rack),
        detail: `${r.messages.map((m) => `${m.name}: ${m.values}`).join('; ')}. Shown on the device page as received; not used in the device totals.` });
    }
    if (!d.last_seen_at) {
      alerts.push({ type: 'info', message: `${d.name} has not reported yet`, at: d.created_at, source, code: d.imei, ...link('overview'),
        detail: 'Registered but no message with this IMEI has arrived. Check the LTE module is powered and configured with this server.' });
    } else if (!d.online) {
      alerts.push({ type: 'fault', message: `${d.name} stopped reporting`, at: d.last_seen_at, source, code: d.imei, ...link('overview'),
        detail: 'No telemetry for more than 20 minutes.' });
    } else {
      const faults = Array.isArray(d.bms_faults) ? d.bms_faults : [];
      if (d.status === 'Fault' && faults.length) {
        // One alert per rack (CAN rack ID + 1, as on the device page), linked to that rack.
        const perRack = d.bms_rack_faults && typeof d.bms_rack_faults === 'object' ? Object.entries(d.bms_rack_faults) : [];
        const words = (names) => names.map((f) => f.replace(/_/g, ' ')).join(', ');
        if (perRack.length) {
          for (const [rack, names] of perRack) {
            alerts.push({ type: 'fault', message: `${d.name} rack ${Number(rack) + 1} BMS fault: ${words(names)}`,
              at: d.last_seen_at, source, code: d.imei, ...link('racks', Number(rack)),
              detail: 'Reported in the rack\'s latest Rack Faults 1 CAN message.' });
          }
        } else {
          alerts.push({ type: 'fault', message: `${d.name} BMS fault: ${words(faults)}`,
            at: d.last_seen_at, source, code: d.imei, ...link('alerts'), detail: 'Reported in the BMS Rack Faults 1 CAN message.' });
        }
      }
      // LTE-only devices have no BMS readings yet; null must not count as a low value.
      if (d.temperature != null && d.temperature >= HIGH_TEMPERATURE_C) {
        alerts.push({ type: 'warning', message: `${d.name} temperature ${d.temperature.toFixed(1)} °C`, at: d.last_seen_at, source, code: d.imei, ...link('racks'),
          detail: `At or above the ${HIGH_TEMPERATURE_C} °C attention threshold.` });
      }
      if (d.soc != null && d.soc <= LOW_SOC_PCT) {
        alerts.push({ type: 'warning', message: `${d.name} state of charge ${d.soc.toFixed(1)} %`, at: d.last_seen_at, source, code: d.imei, ...link('racks'),
          detail: `At or below the ${LOW_SOC_PCT} % attention threshold.` });
      }
    }
  }
  const severity = { fault: 0, warning: 1, info: 2 };
  alerts.sort((a, b) => severity[a.type] - severity[b.type] || new Date(b.at) - new Date(a.at));

  return { counts, fleet, availability, activity, alerts: alerts.slice(0, 10) };
}

/** Racks in raw_data.can (CAN rack ID -> message -> latest frame) whose latest
    frame of any message failed the range checks, with the offending values. */
function outOfRangeRacks(can) {
  if (!can || typeof can !== 'object') return [];
  const out = [];
  for (const [rack, messages] of Object.entries(can)) {
    const bad = Object.entries(messages || {})
      .filter(([, f]) => f && f.valid === false)
      .map(([name, f]) => {
        const keys = [...new Set(Array.isArray(f.invalid) ? f.invalid : [])];
        const values = keys.map((k) => `${k.replace(/_/g, ' ')} ${f.signals?.[k]}`).join(', ');
        return { name, values, at: f.time_utc ? `${f.time_utc.replace(' ', 'T')}Z` : null };
      });
    if (bad.length) {
      const at = bad.map((b) => b.at).filter(Boolean).sort().pop() ?? null;
      out.push({ rack: Number(rack), messages: bad, at });
    }
  }
  return out.sort((a, b) => a.rack - b.rack);
}

/* ---------------------------------------------------------------- router */

async function route(req, res) {
  const url = new URL(req.url, 'http://localhost');
  const p = url.pathname;
  const m = req.method;

  if (m === 'GET' && p === '/api/health') return send(res, 200, { ok: true });
  if (m === 'POST' && p === '/api/auth/login') return send(res, 200, await login(req));

  const user = await authenticate(req);
  if (m === 'GET' && p === '/api/auth/me') return send(res, 200, publicProfile(user));
  if (m === 'POST' && p === '/api/auth/change-password') return send(res, 200, await changePassword(req, user));
  // A temporary password only unlocks the change-password step.
  if (user.must_change_password) throw new HttpError(403, 'Change your temporary password to continue');

  let match;
  if (m === 'GET' && p === '/api/overview') return send(res, 200, await overview(user));
  if (p === '/api/vendors') {
    if (m === 'GET') return send(res, 200, await listVendors(user));
    if (m === 'POST') return send(res, 201, await createVendor(req, user));
  }
  if (m === 'GET' && (match = p.match(/^\/api\/vendors\/([^/]+)$/))) {
    return send(res, 200, await getVendor(user, decodeURIComponent(match[1])));
  }
  if (p === '/api/customers') {
    if (m === 'GET') return send(res, 200, await listCustomers(user, url.searchParams));
    if (m === 'POST') return send(res, 201, await createCustomer(req, user));
  }
  if (m === 'GET' && (match = p.match(/^\/api\/customers\/([^/]+)$/))) {
    return send(res, 200, await getCustomer(user, decodeURIComponent(match[1])));
  }
  if (p === '/api/devices') {
    if (m === 'GET') return send(res, 200, await listDevices(user, url.searchParams));
    if (m === 'POST') return send(res, 201, await createDevice(req, user));
  }
  if (m === 'GET' && (match = p.match(/^\/api\/devices\/([^/]+)\/telemetry\/latest$/))) {
    return send(res, 200, await latestTelemetry(user, decodeURIComponent(match[1])));
  }
  if (m === 'GET' && (match = p.match(/^\/api\/devices\/([^/]+)\/telemetry\/history$/))) {
    return send(res, 200, await telemetryHistory(user, decodeURIComponent(match[1]), url.searchParams));
  }
  if (m === 'GET' && (match = p.match(/^\/api\/devices\/([^/]+)\/racks\/history$/))) {
    return send(res, 200, await rackHistory(user, decodeURIComponent(match[1]), url.searchParams));
  }
  if (m === 'GET' && p === '/api/alarms') return send(res, 200, await listAlarms(user, url.searchParams));
  if (m === 'GET' && p === '/api/fleet/power') return send(res, 200, await fleetPower(user, url.searchParams));
  if (m === 'GET' && p === '/api/fleet/racks') return send(res, 200, await fleetRacks(user));
  if (m === 'GET' && p === '/api/fleet/rack-history') return send(res, 200, await fleetRackHistory(user, url.searchParams));
  if (m === 'GET' && p === '/api/alarms/history') return send(res, 200, await alarmHistory(user, url.searchParams));
  if (m === 'GET' && p === '/api/fleet/reporting') return send(res, 200, await reporting(user));
  if (m === 'POST' && (match = p.match(/^\/api\/devices\/([^/]+)\/alert-actions$/))) {
    return send(res, 200, await updateAlertAction(req, user, decodeURIComponent(match[1])));
  }
  if (m === 'GET' && (match = p.match(/^\/api\/devices\/([^/]+)\/assignees$/))) {
    return send(res, 200, await assignees(user, decodeURIComponent(match[1])));
  }
  if (m === 'GET' && (match = p.match(/^\/api\/devices\/([^/]+)$/))) {
    return send(res, 200, await getDevice(user, decodeURIComponent(match[1])));
  }
  throw new HttpError(404, 'Not found');
}

const server = http.createServer(async (req, res) => {
  if (req.method === 'OPTIONS') {
    res.writeHead(204, cors);
    return res.end();
  }
  try {
    await route(req, res);
  } catch (e) {
    if (e instanceof HttpError) return send(res, e.status, { error: e.message });
    console.error(e);
    send(res, 500, { error: 'Server error' });
  }
});

/* ------------------------------------------------------------------ boot */

// The first admin comes from the environment; later accounts are created in the app.
async function bootstrapAdmin() {
  const [{ count }] = await query("select count(*)::int as count from app_users where role='admin'");
  if (count > 0) return;
  const email = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
  const password = process.env.ADMIN_PASSWORD || '';
  if (!email || password.length < 10) {
    console.error('No admin exists. Set ADMIN_EMAIL and ADMIN_PASSWORD (10+ characters) to create the first one.');
    process.exit(1);
  }
  await query(
    `insert into app_users(email,password_hash,full_name,role,must_change_password) values($1,$2,'Administrator','admin',true)`,
    [email, await bcrypt.hash(password, 12)],
  );
  console.log(`Created initial admin ${email}; the password must be changed at first sign-in.`);
}

await pool.query(fs.readFileSync(path.join(dir, 'init.sql'), 'utf8'));
await bootstrapAdmin();
server.listen(8000, '0.0.0.0', () => console.log('BMS API listening on :8000'));
// Alarm history: record once the schema is in place, then every minute.
setTimeout(recordAlarms, 5000);
setInterval(recordAlarms, ALARM_RECORD_MS);
setTimeout(rollupRacks, 8000);
setInterval(rollupRacks, ROLLUP_MS);
