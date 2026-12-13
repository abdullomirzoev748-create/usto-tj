create extension if not exists pgcrypto;

create table if not exists public.listings (
  id uuid primary key default gen_random_uuid(),
  name text not null check (length(trim(name)) between 1 and 60),
  phone text not null check (length(trim(phone)) between 3 and 30),
  city text not null,
  category text not null,
  title text not null check (length(trim(title)) between 1 and 90),
  description text not null check (length(trim(description)) between 1 and 600),
  price text not null default '' check (length(price) <= 40),
  status text not null default 'pending' check (status in ('pending', 'approved')),
  created_at timestamptz not null default now()
);

create table if not exists public.admin_users (
  user_id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);

alter table public.listings enable row level security;
alter table public.admin_users enable row level security;

revoke all on public.admin_users from anon, authenticated;
grant select on public.admin_users to authenticated;
grant select, insert on public.listings to anon, authenticated;
grant update, delete on public.listings to authenticated;

drop policy if exists "Anyone can read approved listings; admins can read all" on public.listings;
create policy "Anyone can read approved listings; admins can read all"
  on public.listings for select
  using (
    status = 'approved'
    or exists (
      select 1 from public.admin_users
      where admin_users.user_id = auth.uid()
    )
  );

drop policy if exists "Anyone can submit pending listings" on public.listings;
create policy "Anyone can submit pending listings"
  on public.listings for insert
  to anon, authenticated
  with check (status = 'pending');

drop policy if exists "Admins can update listings" on public.listings;
create policy "Admins can update listings"
  on public.listings for update
  to authenticated
  using (
    exists (
      select 1 from public.admin_users
      where admin_users.user_id = auth.uid()
    )
  )
  with check (
    exists (
      select 1 from public.admin_users
      where admin_users.user_id = auth.uid()
    )
  );

drop policy if exists "Admins can delete listings" on public.listings;
create policy "Admins can delete listings"
  on public.listings for delete
  to authenticated
  using (
    exists (
      select 1 from public.admin_users
      where admin_users.user_id = auth.uid()
    )
  );

drop policy if exists "Admins can read their own role" on public.admin_users;
create policy "Admins can read their own role"
  on public.admin_users for select
  to authenticated
  using (user_id = auth.uid());

-- After creating the administrator in Supabase Auth, replace the email and run:
-- insert into public.admin_users (user_id)
-- select id from auth.users where email = 'admin@example.com'
-- on conflict do nothing;
