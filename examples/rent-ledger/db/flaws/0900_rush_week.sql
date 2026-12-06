-- Applied only by the flawed build (preflight.flawed.yml). Each change is the kind that lands during a
-- busy week, with the reason someone had at the time.

-- Payments: RLS switched off "for now" while a CSV import was debugged.
alter table public.payments disable row level security;

-- Properties: the public listings page needed property names.
create policy "Anyone can read properties" on public.properties
  for select
  using (true);

-- Leases: an "active leases" widget on the dashboard.
create policy "Active leases are visible" on public.leases
  for select to authenticated
  using (status = 'active');

-- Leases: inline editing from the resident portal.
create policy "Signed-in users can update leases" on public.leases
  for update to authenticated
  using (auth.uid() is not null);

-- Tickets: let vendors see tickets. The membership check isn't tied to the ticket's org, so any member
-- of any org passes. Nothing in the policy text looks wrong at a glance.
create policy "Members see tickets" on public.tickets
  for select to authenticated
  using (exists (select 1 from public.memberships m where m.user_id = (select auth.uid())));

-- The balances view was recreated from the dashboard and lost security_invoker.
alter view public.lease_balances reset (security_invoker);

-- record_payment was edited in the SQL editor and lost its pinned search_path.
alter function public.record_payment(uuid, integer, text) reset search_path;

-- lease_statement was made security definer to get past a permission error.
alter function public.lease_statement(uuid) security definer;

-- The lease-files bucket was made public so PDF previews would load.
update storage.buckets set public = true where id = 'lease-files';
