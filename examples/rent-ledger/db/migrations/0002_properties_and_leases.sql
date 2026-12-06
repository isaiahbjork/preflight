create table public.properties (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references public.orgs (id) on delete cascade,
  name text not null,
  address text not null,
  units int not null default 1 check (units > 0)
);

create table public.leases (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references public.orgs (id) on delete cascade,
  property_id uuid not null references public.properties (id) on delete cascade,
  unit text not null,
  resident_name text not null,
  resident_email text not null,
  rent_cents int not null check (rent_cents > 0),
  status text not null default 'active' check (status in ('active', 'ended')),
  starts_on date not null
);

-- Payments belong to an org through their lease.
create table public.payments (
  id uuid primary key default gen_random_uuid(),
  lease_id uuid not null references public.leases (id) on delete cascade,
  amount_cents int not null check (amount_cents > 0),
  paid_on date not null,
  method text not null check (method in ('ach', 'card', 'check'))
);

create table public.tickets (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references public.orgs (id) on delete cascade,
  property_id uuid not null references public.properties (id) on delete cascade,
  title text not null,
  status text not null default 'open' check (status in ('open', 'scheduled', 'done')),
  created_by uuid references auth.users (id)
);

create index on public.properties (org_id);
create index on public.leases (org_id);
create index on public.payments (lease_id);
create index on public.tickets (org_id);
