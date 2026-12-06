insert into auth.users (id, email) values
  ('a0000000-0000-4000-8000-00000000000a', 'ana@lindenworks.test'),
  ('b0000000-0000-4000-8000-00000000000b', 'ben@fernhill.test');
insert into public.plans values ('team', 10), ('studio', 50);
insert into public.orgs (id, name, plan) values
  ('11111111-1111-4111-8111-111111111111', 'Linden Works', 'team'),
  ('22222222-2222-4222-8222-222222222222', 'Fern Hill', 'studio');
insert into public.memberships (org_id, user_id, role) values
  ('11111111-1111-4111-8111-111111111111', 'a0000000-0000-4000-8000-00000000000a', 'owner'),
  ('22222222-2222-4222-8222-222222222222', 'b0000000-0000-4000-8000-00000000000b', 'owner');
insert into public.projects (org_id, created_by, name) values
  ('11111111-1111-4111-8111-111111111111', 'a0000000-0000-4000-8000-00000000000a', 'Spring catalogue'),
  ('22222222-2222-4222-8222-222222222222', 'b0000000-0000-4000-8000-00000000000b', 'Site refresh');
insert into public.profiles values
  ('a0000000-0000-4000-8000-00000000000a', 'ana@lindenworks.test', '555-0101'),
  ('b0000000-0000-4000-8000-00000000000b', 'ben@fernhill.test', '555-0102');
insert into public.notes (user_id, body) values
  ('a0000000-0000-4000-8000-00000000000a', 'Call the printer about proofs'),
  ('b0000000-0000-4000-8000-00000000000b', 'Draft the renewal email');
insert into public.invoices (org_id, total) values
  ('11111111-1111-4111-8111-111111111111', 1200),
  ('22222222-2222-4222-8222-222222222222', 900);
refresh materialized view public.org_totals;
insert into public.messages (sender_id, recipient_id, body) values
  ('a0000000-0000-4000-8000-00000000000a', 'b0000000-0000-4000-8000-00000000000b', 'Proofs attached'),
  ('b0000000-0000-4000-8000-00000000000b', 'a0000000-0000-4000-8000-00000000000a', 'Thanks, approved');
insert into public.labels (org_id, name) values
  ('11111111-1111-4111-8111-111111111111', 'urgent'),
  ('22222222-2222-4222-8222-222222222222', 'later');
