-- Aegis: Supabase security checks. Paste into the SQL editor and run each query.
-- A healthy project returns no rows for checks 1 to 5. Checks 6 and 7 are lists to review.

-- 1. Tables in the public schema without Row Level Security (readable by anyone with the anon key)
select n.nspname as schema_name, c.relname as table_name
from pg_class c
join pg_namespace n on n.oid = c.relnamespace
where c.relkind in ('r', 'p')
  and n.nspname = 'public'
  and not c.relrowsecurity;

-- 2. Policies that trust user_metadata (users can edit it themselves)
select schemaname, tablename, policyname
from pg_policies
where coalesce(qual, '') ilike '%user_metadata%'
   or coalesce(with_check, '') ilike '%user_metadata%';

-- 3. Write policies open to every row (anyone with the role can change or delete anything)
select schemaname, tablename, policyname, cmd, roles
from pg_policies
where cmd in ('INSERT', 'UPDATE', 'DELETE', 'ALL')
  and (coalesce(qual, '') = 'true' or coalesce(with_check, '') = 'true');

-- 4. SECURITY DEFINER functions in public without a fixed search_path
select p.proname as function_name
from pg_proc p
join pg_namespace n on n.oid = p.pronamespace
where n.nspname = 'public'
  and p.prosecdef
  and not exists (
    select 1
    from unnest(coalesce(p.proconfig, '{}'::text[])) as cfg
    where cfg like 'search_path=%'
  );

-- 5. Views in public that run with their owner's rights (they bypass RLS)
select c.relname as view_name
from pg_class c
join pg_namespace n on n.oid = c.relnamespace
where c.relkind = 'v'
  and n.nspname = 'public'
  and not exists (
    select 1
    from unnest(coalesce(c.reloptions, '{}'::text[])) as opt
    where opt in ('security_invoker=true', 'security_invoker=on', 'security_invoker=1')
  );

-- 6. Review: every policy in public, to read who can do what
select tablename, policyname, cmd, roles, qual, with_check
from pg_policies
where schemaname = 'public'
order by tablename, cmd;

-- 7. Review: functions the anon role may execute (callable through the API as RPC)
select r.routine_name
from information_schema.role_routine_grants r
where r.grantee = 'anon'
  and r.routine_schema = 'public'
order by r.routine_name;
