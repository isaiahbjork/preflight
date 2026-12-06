-- What each lease has paid. security_invoker, so the policies on leases and payments apply to the caller.
create view public.lease_balances with (security_invoker = true) as
  select l.id as lease_id, l.org_id, l.unit, l.resident_name, l.rent_cents,
         coalesce(sum(p.amount_cents), 0)::int as paid_cents
    from public.leases l
    left join public.payments p on p.lease_id = l.id
   group by l.id;

-- Called from the app as an RPC. Definer rights so it can write the payment, after checking the caller
-- may edit the lease's org.
create function public.record_payment(lease uuid, amount int, method text) returns uuid
language plpgsql security definer set search_path = ''
as $$
declare
  new_id uuid;
begin
  if not exists (select 1 from public.leases l where l.id = lease and private.can_edit(l.org_id)) then
    raise exception 'not allowed' using errcode = '42501';
  end if;
  insert into public.payments (lease_id, amount_cents, paid_on, method)
  values (lease, amount, current_date, method)
  returning id into new_id;
  return new_id;
end
$$;

-- A lease's payment history. Invoker rights: the payments policy decides what comes back.
create function public.lease_statement(lease uuid) returns table (paid_on date, amount_cents int, method text)
language sql stable security invoker set search_path = ''
as $$
  select p.paid_on, p.amount_cents, p.method from public.payments p where p.lease_id = lease order by p.paid_on
$$;
