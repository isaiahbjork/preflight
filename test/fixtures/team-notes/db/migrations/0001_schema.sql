-- Team Notes: workspaces with projects, plus per-user profiles and notes.
-- A second, independent schema for the tests. Four policies are wrong on purpose; see per-user.test.ts.

create table public.plans (id text primary key, seats int not null);
create table public.orgs (id uuid primary key default gen_random_uuid(), name text not null, plan text references public.plans(id));
create table public.memberships (
  org_id uuid not null references public.orgs(id),
  user_id uuid not null references auth.users(id),
  role text not null default 'member',
  primary key (org_id, user_id)
);
create table public.projects (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references public.orgs(id),
  created_by uuid references auth.users(id),
  name text not null
);
create table public.profiles (id uuid primary key references auth.users(id), email text, phone text);
create table public.notes (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id),
  body text not null
);

alter table public.plans enable row level security;
alter table public.orgs enable row level security;
alter table public.memberships enable row level security;
alter table public.projects enable row level security;
alter table public.profiles enable row level security;
alter table public.notes enable row level security;

grant select on public.plans to anon, authenticated;
grant select, insert, update, delete on public.orgs, public.memberships, public.projects, public.profiles, public.notes to authenticated;
grant select on public.profiles to anon;

-- A lookup table with no owner: `using (true)` is right here.
create policy "plans are public" on public.plans for select using (true);

create policy "own memberships" on public.memberships for select to authenticated
  using (user_id = (select auth.uid()));
create policy "own orgs" on public.orgs for select to authenticated
  using (id in (select org_id from public.memberships where user_id = (select auth.uid())));
create policy "read projects" on public.projects for select to authenticated
  using (org_id in (select org_id from public.memberships where user_id = (select auth.uid())));

-- Planted: insert checks the creator, not the workspace, so a project can be filed in any workspace.
create policy "insert projects" on public.projects for insert to authenticated
  with check (created_by = (select auth.uid()));

-- Planted: USING checks the workspace, WITH CHECK only that someone is signed in. Through the API the
-- SELECT policy, which an updated row must also pass, happens to stop a move today, so it reports as low.
create policy "update projects" on public.projects for update to authenticated
  using (org_id in (select org_id from public.memberships where user_id = (select auth.uid())))
  with check ((select auth.uid()) is not null);

-- Planted: every profile, email and phone readable by anyone, signed in or not.
create policy "profiles are public" on public.profiles for select using (true);
create policy "own profile" on public.profiles for update to authenticated
  using (id = (select auth.uid()));

-- Planted: any signed-in user can read every note.
create policy "signed in read notes" on public.notes for select to authenticated
  using ((select auth.uid()) is not null);
create policy "own notes" on public.notes for all to authenticated
  using (user_id = (select auth.uid()));

-- Planted: membership read from user_metadata, which any user can rewrite for themselves.
create table public.invoices (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references public.orgs(id),
  total int not null
);
alter table public.invoices enable row level security;
grant select on public.invoices to authenticated;
create policy "invoices by claimed org" on public.invoices for select to authenticated
  using (org_id = ((select auth.jwt()) -> 'user_metadata' ->> 'org_id')::uuid);

-- Planted: a materialized view of every org's totals, readable by any signed-in user.
create materialized view public.org_totals as
  select org_id, sum(total) as total from public.invoices group by org_id;
grant select on public.org_totals to authenticated;

-- A message names two users. "Both parties read it" is correct and must not be reported.
create table public.messages (
  id uuid primary key default gen_random_uuid(),
  sender_id uuid not null references auth.users(id),
  recipient_id uuid not null references auth.users(id),
  body text not null
);
alter table public.messages enable row level security;
grant select, insert on public.messages to authenticated;
create policy "parties read messages" on public.messages for select to authenticated
  using ((select auth.uid()) in (sender_id, recipient_id));
create policy "send as yourself" on public.messages for insert to authenticated
  with check (sender_id = (select auth.uid()));

-- A trigger files every new label under the creator's own workspace, whatever the client sends.
-- The probe must see that an insert lands in the caller's workspace, not report it.
create table public.labels (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references public.orgs(id),
  name text not null
);
alter table public.labels enable row level security;
grant select, insert on public.labels to authenticated;
create function private_label_org() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if auth.uid() is not null then
    new.org_id := (select m.org_id from public.memberships m where m.user_id = auth.uid() limit 1);
  end if;
  return new;
end $$;
create trigger labels_org before insert on public.labels for each row execute function private_label_org();
revoke execute on function private_label_org() from public, anon, authenticated;
create policy "read labels" on public.labels for select to authenticated
  using (org_id in (select org_id from public.memberships where user_id = (select auth.uid())));
create policy "insert labels" on public.labels for insert to authenticated
  with check ((select auth.uid()) is not null);
