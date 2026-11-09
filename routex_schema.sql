-- =====================================================================
-- RouteX v2 : Supabase schema
-- Run this whole file once in: Supabase Dashboard > SQL Editor > New query
-- =====================================================================

create extension if not exists pgcrypto;

-- ---------- TABLES ----------------------------------------------------

-- Admins: the ONLY way to become admin. Filled manually (see step at bottom).
create table if not exists public.admins (
  user_id uuid primary key references auth.users(id) on delete cascade
);

-- Minimal profile for every logged-in user (no role stored here on purpose).
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text,
  created_at timestamptz not null default now()
);

create table if not exists public.vehicles (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  plate text not null,
  seats int not null default 14 check (seats > 0),
  fare int not null default 15 check (fare >= 0),
  seats_taken int not null default 0 check (seats_taken >= 0),
  driver_id uuid references public.profiles(id) on delete set null,
  status text not null default 'waiting' check (status in ('waiting','active')),
  queue_pos int not null default 0,
  created_at timestamptz not null default now()
);

create table if not exists public.trips (
  id uuid primary key default gen_random_uuid(),
  vehicle_id uuid not null references public.vehicles(id) on delete cascade,
  driver_id uuid references public.profiles(id) on delete set null,
  started_at timestamptz not null default now(),
  ended_at timestamptz,
  boarded_count int not null default 0,
  revenue int not null default 0
);

create table if not exists public.bookings (
  id uuid primary key default gen_random_uuid(),
  vehicle_id uuid not null references public.vehicles(id) on delete cascade,
  passenger_id uuid not null references public.profiles(id) on delete cascade,
  trip_id uuid references public.trips(id) on delete set null,
  status text not null default 'booked'
    check (status in ('booked','boarded','completed','cancelled','no_show')),
  fare int not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- A passenger can hold only ONE active booking at a time.
create unique index if not exists one_active_booking_per_passenger
  on public.bookings(passenger_id)
  where status in ('booked','boarded');

create index if not exists bookings_vehicle_status_idx
  on public.bookings(vehicle_id, status);

-- ---------- HELPERS ---------------------------------------------------

create or replace function public.is_admin()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (select 1 from public.admins where user_id = auth.uid());
$$;

-- Auto-create a profile when a user signs up. Never trusts client metadata for roles.
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  insert into public.profiles (id, full_name)
  values (new.id, new.raw_user_meta_data->>'full_name')
  on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- ---------- ROW LEVEL SECURITY ----------------------------------------

alter table public.admins   enable row level security;
alter table public.profiles enable row level security;
alter table public.vehicles enable row level security;
alter table public.trips    enable row level security;
alter table public.bookings enable row level security;

drop policy if exists admins_self on public.admins;
create policy admins_self on public.admins
  for select to authenticated using (user_id = auth.uid());

drop policy if exists profiles_self on public.profiles;
create policy profiles_self on public.profiles
  for select to authenticated using (id = auth.uid());

drop policy if exists vehicles_read on public.vehicles;
create policy vehicles_read on public.vehicles
  for select to authenticated using (true);

drop policy if exists vehicles_admin_write on public.vehicles;
create policy vehicles_admin_write on public.vehicles
  for all to authenticated using (public.is_admin()) with check (public.is_admin());

drop policy if exists trips_read on public.trips;
create policy trips_read on public.trips
  for select to authenticated using (true);

drop policy if exists bookings_read on public.bookings;
create policy bookings_read on public.bookings
  for select to authenticated using (
    passenger_id = auth.uid()
    or public.is_admin()
    or exists (
      select 1 from public.vehicles v
      where v.id = bookings.vehicle_id and v.driver_id = auth.uid()
    )
  );

-- No direct insert/update/delete from clients on bookings, trips, or driver fields.
-- Everything goes through the RPC functions below, which run atomically.

-- ---------- RPC FUNCTIONS (all transactional) -------------------------

-- Passenger: book one seat
create or replace function public.book_seat(p_vehicle uuid)
returns uuid
language plpgsql
security definer
set search_path = public
as $$
declare
  v vehicles%rowtype;
  bid uuid;
begin
  if auth.uid() is null then raise exception 'not_authenticated'; end if;

  select * into v from vehicles where id = p_vehicle for update;
  if not found then raise exception 'vehicle_not_found'; end if;
  if v.status <> 'waiting' then raise exception 'vehicle_not_accepting'; end if;
  if v.seats_taken >= v.seats then raise exception 'vehicle_full'; end if;

  insert into bookings (vehicle_id, passenger_id, status, fare)
  values (p_vehicle, auth.uid(), 'booked', v.fare)
  returning id into bid;

  update vehicles set seats_taken = seats_taken + 1 where id = p_vehicle;
  return bid;
exception
  when unique_violation then raise exception 'already_has_booking';
end;
$$;

-- Passenger: cancel own booking (only before the trip starts)
create or replace function public.cancel_booking(p_booking uuid)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  b bookings%rowtype;
  v_status text;
begin
  if auth.uid() is null then raise exception 'not_authenticated'; end if;

  select * into b from bookings
    where id = p_booking and passenger_id = auth.uid() for update;
  if not found then raise exception 'booking_not_found'; end if;
  if b.status <> 'booked' then raise exception 'cannot_cancel'; end if;

  select status into v_status from vehicles where id = b.vehicle_id;
  if v_status <> 'waiting' then raise exception 'cannot_cancel'; end if;

  update bookings set status = 'cancelled', updated_at = now() where id = b.id;
  update vehicles set seats_taken = greatest(seats_taken - 1, 0) where id = b.vehicle_id;
end;
$$;

-- Driver: claim an unassigned vehicle (one vehicle per driver)
create or replace function public.claim_vehicle(p_vehicle uuid)
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  if auth.uid() is null then raise exception 'not_authenticated'; end if;
  if exists (select 1 from vehicles where driver_id = auth.uid()) then
    raise exception 'already_claimed';
  end if;

  update vehicles set driver_id = auth.uid()
    where id = p_vehicle and driver_id is null;
  if not found then raise exception 'vehicle_claimed'; end if;
end;
$$;

-- Driver: start trip. Only the first vehicle in the queue may start.
create or replace function public.start_trip(p_vehicle uuid)
returns uuid
language plpgsql
security definer
set search_path = public
as $$
declare
  v vehicles%rowtype;
  first_q int;
  tid uuid;
begin
  select * into v from vehicles where id = p_vehicle for update;
  if not found or v.driver_id is distinct from auth.uid() then
    raise exception 'not_driver';
  end if;
  if v.status <> 'waiting' then raise exception 'trip_already_active'; end if;

  select min(queue_pos) into first_q from vehicles where status = 'waiting';
  if first_q <> v.queue_pos then raise exception 'not_your_turn'; end if;

  update vehicles set status = 'active' where id = p_vehicle;
  insert into trips (vehicle_id, driver_id)
    values (p_vehicle, auth.uid()) returning id into tid;
  return tid;
end;
$$;

-- Driver: confirm a passenger boarded
create or replace function public.confirm_boarding(p_booking uuid)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  b bookings%rowtype;
  v vehicles%rowtype;
begin
  select * into b from bookings where id = p_booking for update;
  if not found then raise exception 'booking_not_found'; end if;

  select * into v from vehicles where id = b.vehicle_id;
  if v.driver_id is distinct from auth.uid() then raise exception 'not_driver'; end if;
  if v.status <> 'active' then raise exception 'trip_not_active'; end if;
  if b.status <> 'booked' then raise exception 'cannot_board'; end if;

  update bookings
    set status = 'boarded',
        trip_id = (select t.id from trips t
                   where t.vehicle_id = v.id and t.ended_at is null
                   order by t.started_at desc limit 1),
        updated_at = now()
    where id = b.id;
end;
$$;

-- Driver: end trip. Boarded = completed (paid). Not boarded = no_show.
-- Revenue is computed from boarded passengers only, not from bookings.
create or replace function public.end_trip(p_vehicle uuid)
returns int
language plpgsql
security definer
set search_path = public
as $$
declare
  v vehicles%rowtype;
  t trips%rowtype;
  rev int;
  boarded int;
  maxq int;
begin
  select * into v from vehicles where id = p_vehicle for update;
  if not found or v.driver_id is distinct from auth.uid() then
    raise exception 'not_driver';
  end if;
  if v.status <> 'active' then raise exception 'trip_not_active'; end if;

  select * into t from trips
    where vehicle_id = p_vehicle and ended_at is null
    order by started_at desc limit 1 for update;

  update bookings set status = 'no_show', updated_at = now()
    where vehicle_id = p_vehicle and status = 'booked';
  update bookings set status = 'completed', updated_at = now()
    where vehicle_id = p_vehicle and status = 'boarded';

  select count(*), coalesce(sum(fare), 0) into boarded, rev
    from bookings
    where vehicle_id = p_vehicle and status = 'completed' and trip_id = t.id;

  update trips set ended_at = now(), boarded_count = boarded, revenue = rev
    where id = t.id;

  select coalesce(max(queue_pos), 0) into maxq from vehicles;
  update vehicles
    set status = 'waiting', seats_taken = 0, queue_pos = maxq + 1
    where id = p_vehicle;

  return rev;
end;
$$;

-- Lock the functions to logged-in users only
revoke all on function public.book_seat(uuid)        from public, anon;
revoke all on function public.cancel_booking(uuid)   from public, anon;
revoke all on function public.claim_vehicle(uuid)    from public, anon;
revoke all on function public.start_trip(uuid)       from public, anon;
revoke all on function public.confirm_boarding(uuid) from public, anon;
revoke all on function public.end_trip(uuid)         from public, anon;
grant execute on function public.book_seat(uuid)        to authenticated;
grant execute on function public.cancel_booking(uuid)   to authenticated;
grant execute on function public.claim_vehicle(uuid)    to authenticated;
grant execute on function public.start_trip(uuid)       to authenticated;
grant execute on function public.confirm_boarding(uuid) to authenticated;
grant execute on function public.end_trip(uuid)         to authenticated;

-- ---------- REALTIME --------------------------------------------------

do $$
begin
  alter publication supabase_realtime add table public.vehicles;
exception when duplicate_object then null;
end $$;
do $$
begin
  alter publication supabase_realtime add table public.bookings;
exception when duplicate_object then null;
end $$;
do $$
begin
  alter publication supabase_realtime add table public.trips;
exception when duplicate_object then null;
end $$;

-- =====================================================================
-- AFTER RUNNING THE ABOVE:
-- 1) Sign in once in the app with your admin email so Supabase creates your user.
-- 2) Go to Authentication > Users, copy your user's UUID.
-- 3) Run the line below, replacing the placeholder with that UUID:
--
--    insert into public.admins (user_id) values ('PASTE-YOUR-USER-UUID-HERE');
--
-- Admin status is never stored in the HTML file.
-- =====================================================================
