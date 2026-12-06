-- Rent Ledger: property-management companies (orgs) and the people who work in them.
-- Renters are called residents throughout, so "tenant" only ever means a customer org.

create table public.orgs (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  created_at timestamptz not null default now()
);

create table public.memberships (
  org_id uuid not null references public.orgs (id) on delete cascade,
  user_id uuid not null references auth.users (id) on delete cascade,
  role text not null check (role in ('owner', 'manager', 'viewer')),
  primary key (org_id, user_id)
);

-- Helpers live outside the API schema, so they can't be called as RPCs.
create schema private;
grant usage on schema private to authenticated;

-- The orgs the caller belongs to. security definer so that policies which call it don't recurse into
-- the memberships policy; search_path is pinned and every name is qualified.
create function private.my_org_ids() returns setof uuid
language sql stable security definer set search_path = ''
as $$
  select org_id from public.memberships where user_id = (select auth.uid())
$$;

create function private.can_edit(org uuid) returns boolean
language sql stable security definer set search_path = ''
as $$
  select exists (
    select 1 from public.memberships
     where org_id = org and user_id = (select auth.uid()) and role in ('owner', 'manager')
  )
$$;

alter table public.orgs enable row level security;
alter table public.memberships enable row level security;

create policy "Members read their orgs" on public.orgs
  for select to authenticated
  using (id in (select private.my_org_ids()));

create policy "Members read their org's roster" on public.memberships
  for select to authenticated
  using (org_id in (select private.my_org_ids()));
