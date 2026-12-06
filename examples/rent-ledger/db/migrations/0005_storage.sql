-- Signed lease PDFs, one folder per org: lease-files/<org_id>/<lease_id>.pdf
insert into storage.buckets (id, name, public) values ('lease-files', 'lease-files', false);

create policy "Members read their org's lease files" on storage.objects
  for select to authenticated
  using (bucket_id = 'lease-files' and (storage.foldername(name))[1]::uuid in (select private.my_org_ids()));
