-- INTENTIONALLY VULNERABLE DEMO
create extension if not exists vector;

create table public.profiles (
  id uuid primary key references auth.users,
  display_name text,
  is_admin boolean default false
);
alter table public.profiles enable row level security;
create policy "profiles readable by logged in users" on public.profiles
  for select using (auth.role() = 'authenticated');

create table public.chats (
  id bigserial primary key,
  user_id uuid references auth.users,
  messages jsonb
);
alter table public.chats enable row level security;
create policy "anyone can do anything" on public.chats for all using (true) with check (true);

-- BUG: RLS never enabled on documents (embeddings of every customer's files)
create table public.documents (
  id bigserial primary key,
  org_id uuid,
  content text,
  embedding vector(1536)
);

create function public.match_documents(query_embedding vector(1536), match_count int)
returns setof public.documents
language sql security definer as $$
  select * from public.documents order by embedding <-> query_embedding limit match_count;
$$;

insert into storage.buckets (id, name, public) values ('uploads', 'uploads', true);
