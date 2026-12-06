alter table public.properties enable row level security;
alter table public.leases enable row level security;
alter table public.payments enable row level security;
alter table public.tickets enable row level security;

create policy "Members read properties" on public.properties
  for select to authenticated
  using (org_id in (select private.my_org_ids()));

create policy "Managers edit properties" on public.properties
  for all to authenticated
  using (private.can_edit(org_id))
  with check (private.can_edit(org_id));

create policy "Members read leases" on public.leases
  for select to authenticated
  using (org_id in (select private.my_org_ids()));

create policy "Managers edit leases" on public.leases
  for all to authenticated
  using (private.can_edit(org_id))
  with check (private.can_edit(org_id));

create policy "Members read payments" on public.payments
  for select to authenticated
  using (exists (
    select 1 from public.leases l
     where l.id = payments.lease_id and l.org_id in (select private.my_org_ids())
  ));

create policy "Managers record payments" on public.payments
  for insert to authenticated
  with check (exists (
    select 1 from public.leases l
     where l.id = payments.lease_id and private.can_edit(l.org_id)
  ));

create policy "Members read tickets" on public.tickets
  for select to authenticated
  using (org_id in (select private.my_org_ids()));

create policy "Members open tickets" on public.tickets
  for insert to authenticated
  with check (org_id in (select private.my_org_ids()) and created_by = (select auth.uid()));

create policy "Managers update tickets" on public.tickets
  for update to authenticated
  using (private.can_edit(org_id))
  with check (private.can_edit(org_id));
