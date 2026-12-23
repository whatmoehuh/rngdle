-- RNGdle: username + password accounts, private saves and a shared leaderboard.
-- Paste all of this into Supabase → SQL Editor → New query, then tap "Run". Running it twice is harmless.
-- The browser never touches the tables directly: it can only call the rng_* functions at the bottom.

-- 1. Remove the earlier email-based setup (it held no game data yet)
drop trigger  if exists on_player_removed on public.players_allowed;
drop table    if exists public.board, public.saves, public.players_allowed cascade;
drop function if exists public.drop_removed_player(), public.is_player(), public.is_admin(), public.my_email();

-- 2. Tables
create extension if not exists pgcrypto with schema extensions;

create table if not exists public.rng_accounts (
  id         uuid primary key default gen_random_uuid(),
  username   text not null unique check (username ~ '^[a-z0-9_]{3,20}$'),   -- lowercase, for logging in
  display    text not null,                                                   -- as typed, for showing
  pw_hash    text not null,                                                   -- bcrypt, never the password
  created_at timestamptz not null default now()
);
create table if not exists public.rng_sessions (
  token_hash text primary key,                                                -- sha256 of the sign-in token
  account_id uuid not null references public.rng_accounts(id) on delete cascade,
  created_at timestamptz not null default now(),
  last_used  timestamptz not null default now()
);
create table if not exists public.rng_saves (
  account_id uuid primary key references public.rng_accounts(id) on delete cascade,
  data       jsonb not null,
  updated_at timestamptz not null default now()
);
create table if not exists public.rng_board (
  account_id uuid primary key references public.rng_accounts(id) on delete cascade,
  data       jsonb not null,
  updated_at timestamptz not null default now()
);

-- Row-level security on, and no policies: nobody can read or write these tables directly.
alter table public.rng_accounts enable row level security;
alter table public.rng_sessions enable row level security;
alter table public.rng_saves    enable row level security;
alter table public.rng_board    enable row level security;
revoke all on public.rng_accounts, public.rng_sessions, public.rng_saves, public.rng_board from anon, authenticated;

-- 3. Internal helpers (not callable from the website)
create or replace function public.rng_session(p_token text) returns uuid
  language sql security definer set search_path = public, extensions as $$
  update public.rng_sessions set last_used = now()
   where token_hash = encode(extensions.digest(coalesce(p_token, ''), 'sha256'), 'hex')
  returning account_id $$;

create or replace function public.rng_new_session(p_account uuid) returns text
  language plpgsql security definer set search_path = public, extensions as $$
declare t text := encode(extensions.gen_random_bytes(32), 'hex');
begin
  insert into public.rng_sessions (token_hash, account_id) values (encode(extensions.digest(t, 'sha256'), 'hex'), p_account);
  return t;
end $$;

revoke all on function public.rng_session(text), public.rng_new_session(uuid) from public, anon, authenticated;

-- 4. What the website may call
create or replace function public.rng_register(p_username text, p_password text) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare u text := lower(trim(coalesce(p_username, ''))); a uuid;
begin
  if u !~ '^[a-z0-9_]{3,20}$' then raise exception 'bad_username'; end if;
  if length(coalesce(p_password, '')) < 6 or length(p_password) > 72 then raise exception 'bad_password'; end if;
  begin
    insert into public.rng_accounts (username, display, pw_hash)
    values (u, trim(p_username), extensions.crypt(p_password, extensions.gen_salt('bf', 10)))
    returning id into a;
  exception when unique_violation then raise exception 'username_taken';
  end;
  return json_build_object('token', public.rng_new_session(a), 'id', a, 'username', trim(p_username), 'save', null);
end $$;

create or replace function public.rng_login(p_username text, p_password text) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare acc public.rng_accounts;
begin
  select * into acc from public.rng_accounts where username = lower(trim(coalesce(p_username, '')));
  if not found or acc.pw_hash <> extensions.crypt(coalesce(p_password, ''), acc.pw_hash) then raise exception 'wrong_login'; end if;
  return json_build_object('token', public.rng_new_session(acc.id), 'id', acc.id, 'username', acc.display,
                           'save', (select data from public.rng_saves where account_id = acc.id));
end $$;

create or replace function public.rng_load(p_token text) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare a uuid := public.rng_session(p_token);
begin
  if a is null then raise exception 'signed_out'; end if;
  return json_build_object('id', a, 'username', (select display from public.rng_accounts where id = a),
                           'save', (select data from public.rng_saves where account_id = a));
end $$;

create or replace function public.rng_save(p_token text, p_save jsonb, p_board jsonb) returns void
  language plpgsql security definer set search_path = public, extensions as $$
declare a uuid := public.rng_session(p_token);
begin
  if a is null then raise exception 'signed_out'; end if;
  if p_save is null or pg_column_size(p_save) > 300000 or pg_column_size(p_board) > 20000 then raise exception 'too_big'; end if;
  insert into public.rng_saves (account_id, data, updated_at) values (a, p_save, now())
    on conflict (account_id) do update set data = excluded.data, updated_at = now();
  if p_board is not null then
    insert into public.rng_board (account_id, data, updated_at) values (a, p_board, now())
      on conflict (account_id) do update set data = excluded.data, updated_at = now();
  end if;
end $$;

create or replace function public.rng_board(p_token text) returns json
  language plpgsql security definer set search_path = public, extensions as $$
begin
  if public.rng_session(p_token) is null then raise exception 'signed_out'; end if;
  return coalesce((select json_agg(json_build_object('id', b.account_id, 'username', a.display, 'data', b.data))
                     from public.rng_board b join public.rng_accounts a on a.id = b.account_id), '[]'::json);
end $$;

create or replace function public.rng_logout(p_token text) returns void
  language sql security definer set search_path = public, extensions as $$
  delete from public.rng_sessions where token_hash = encode(extensions.digest(coalesce(p_token, ''), 'sha256'), 'hex') $$;

revoke all on function public.rng_register(text, text), public.rng_login(text, text), public.rng_load(text),
  public.rng_save(text, jsonb, jsonb), public.rng_board(text), public.rng_logout(text) from public;
grant execute on function public.rng_register(text, text), public.rng_login(text, text), public.rng_load(text),
  public.rng_save(text, jsonb, jsonb), public.rng_board(text), public.rng_logout(text) to anon, authenticated;

-- 5. Server-side rolls with a cooldown: numbers come from the database, at most one roll per cooldown per account.
--    (rng_roll is redefined further down; the last version, in the v1.1.0 section, is the one that counts.)
alter table public.rng_accounts add column if not exists next_roll_at timestamptz not null default now();

create or replace function public.rng_roll(p_token text) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare a uuid := public.rng_session(p_token); nxt timestamptz;
begin
  if a is null then raise exception 'signed_out'; end if;
  update public.rng_accounts set next_roll_at = now() + interval '10 seconds'
   where id = a and next_roll_at <= now()
  returning next_roll_at into nxt;
  if not found then
    select next_roll_at into nxt from public.rng_accounts where id = a;
    return json_build_object('ok', false, 'wait_ms', greatest(0, ceil(extract(epoch from nxt - now()) * 1000)));
  end if;
  return json_build_object('ok', true, 'number', floor(random() * 1000001)::int,
                           'wait_ms', ceil(extract(epoch from nxt - now()) * 1000));
end $$;

create or replace function public.rng_load(p_token text) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare a uuid := public.rng_session(p_token);
begin
  if a is null then raise exception 'signed_out'; end if;
  return json_build_object('id', a, 'username', (select display from public.rng_accounts where id = a),
                           'save', (select data from public.rng_saves where account_id = a),
                           'wait_ms', (select greatest(0, ceil(extract(epoch from next_roll_at - now()) * 1000)) from public.rng_accounts where id = a));
end $$;

revoke all on function public.rng_roll(text) from public;
grant execute on function public.rng_roll(text) to anon, authenticated;

-- 6. Seasons: saves carry a season number, and saves from an older season are refused.
--    The tool that started a new season (and deleted all scores) was removed in v1.1.0, so the season stays 1.
create table if not exists public.rng_meta (
  id     boolean primary key default true check (id),
  season int not null default 1
);
insert into public.rng_meta (id) values (true) on conflict (id) do nothing;
alter table public.rng_meta enable row level security;
revoke all on public.rng_meta from anon, authenticated;

create or replace function public.rng_load(p_token text) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare a uuid := public.rng_session(p_token);
begin
  if a is null then raise exception 'signed_out'; end if;
  return json_build_object('id', a, 'username', (select display from public.rng_accounts where id = a),
                           'save', (select data from public.rng_saves where account_id = a),
                           'season', (select season from public.rng_meta),
                           'wait_ms', (select greatest(0, ceil(extract(epoch from next_roll_at - now()) * 1000)) from public.rng_accounts where id = a));
end $$;

drop function if exists public.rng_save(text, jsonb, jsonb);
create or replace function public.rng_save(p_token text, p_save jsonb, p_board jsonb, p_season int) returns void
  language plpgsql security definer set search_path = public, extensions as $$
declare a uuid := public.rng_session(p_token);
begin
  if a is null then raise exception 'signed_out'; end if;
  if p_season is distinct from (select season from public.rng_meta) then raise exception 'new_season'; end if;
  if p_save is null or pg_column_size(p_save) > 300000 or pg_column_size(p_board) > 20000 then raise exception 'too_big'; end if;
  insert into public.rng_saves (account_id, data, updated_at) values (a, p_save, now())
    on conflict (account_id) do update set data = excluded.data, updated_at = now();
  if p_board is not null then
    insert into public.rng_board (account_id, data, updated_at) values (a, p_board, now())
      on conflict (account_id) do update set data = excluded.data, updated_at = now();
  end if;
end $$;
revoke all on function public.rng_save(text, jsonb, jsonb, int) from public;
grant execute on function public.rng_save(text, jsonb, jsonb, int) to anon, authenticated;

-- 7. Rigged rolls (owner only): make a player's next rolls land on a chosen number. They don't count for anything.
create table if not exists public.rng_pranks (
  account_id uuid primary key references public.rng_accounts(id) on delete cascade,
  number     int not null check (number between 0 and 1000000),
  remaining  int not null check (remaining >= 0)
);
alter table public.rng_pranks enable row level security;
revoke all on public.rng_pranks from anon, authenticated;

-- select public.rng_prank('gurfild', 302539, 10);   -- next 10 rolls of gurfild are 302539
-- select public.rng_prank('gurfild', 0, 0);         -- stop it early
create or replace function public.rng_prank(p_username text, p_number int, p_times int) returns text
  language plpgsql security definer set search_path = public as $$
declare a uuid;
begin
  select id into a from public.rng_accounts where username = lower(trim(p_username));
  if a is null then return 'No player called ' || p_username; end if;
  insert into public.rng_pranks (account_id, number, remaining) values (a, p_number, greatest(p_times, 0))
    on conflict (account_id) do update set number = excluded.number, remaining = excluded.remaining;
  return case when p_times > 0 then 'Next ' || p_times || ' rolls of ' || p_username || ' will be ' || p_number || ' (not counted).'
              else 'Prank for ' || p_username || ' switched off.' end;
end $$;
revoke all on function public.rng_prank(text, int, int) from public, anon, authenticated;

-- 8. Daily crown: remembers everyone's best roll per day (German time); yesterday's best roller gets a crown on the leaderboard.
create table if not exists public.rng_daily (
  day        date not null,
  account_id uuid not null references public.rng_accounts(id) on delete cascade,
  best_ep    bigint not null,
  best_number int,
  reached_at timestamptz not null default now(),
  primary key (day, account_id)
);
alter table public.rng_daily enable row level security;
revoke all on public.rng_daily from anon, authenticated;

create or replace function public.rng_save(p_token text, p_save jsonb, p_board jsonb, p_season int) returns void
  language plpgsql security definer set search_path = public, extensions as $$
declare a uuid := public.rng_session(p_token); d date; today date := (now() at time zone 'Europe/Berlin')::date; ep bigint;
begin
  if a is null then raise exception 'signed_out'; end if;
  if p_season is distinct from (select season from public.rng_meta) then raise exception 'new_season'; end if;
  if p_save is null or pg_column_size(p_save) > 300000 or pg_column_size(p_board) > 20000 then raise exception 'too_big'; end if;
  insert into public.rng_saves (account_id, data, updated_at) values (a, p_save, now())
    on conflict (account_id) do update set data = excluded.data, updated_at = now();
  if p_board is not null then
    insert into public.rng_board (account_id, data, updated_at) values (a, p_board, now())
      on conflict (account_id) do update set data = excluded.data, updated_at = now();
    -- remember the day's best (only for today, or yesterday for saves that arrive just after midnight)
    begin
      d := (p_board -> 'day' ->> 'key')::date;
      ep := (p_board -> 'day' ->> 'best_ep')::bigint;
    exception when others then d := null;
    end;
    if d in (today, today - 1) and ep > 0 then
      insert into public.rng_daily (day, account_id, best_ep, best_number) values (d, a, ep, (p_board -> 'day' ->> 'best_number')::int)
        on conflict (day, account_id) do update
          set best_number = case when excluded.best_ep > public.rng_daily.best_ep then excluded.best_number else public.rng_daily.best_number end,
              reached_at  = case when excluded.best_ep > public.rng_daily.best_ep then now() else public.rng_daily.reached_at end,
              best_ep     = greatest(public.rng_daily.best_ep, excluded.best_ep);
    end if;
  end if;
end $$;

-- 9. Leaderboard: also send each player's sum of daily bests for the current month (German time).
--    (rng_board is redefined in the v1.0.2 section below with streak crowns and the online flag.)
create or replace function public.rng_board(p_token text) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare champ uuid; today date := (now() at time zone 'Europe/Berlin')::date;
begin
  if public.rng_session(p_token) is null then raise exception 'signed_out'; end if;
  select account_id into champ from public.rng_daily
   where day = today - 1
   order by best_ep desc, reached_at asc limit 1;                  -- a tie goes to whoever got there first
  return coalesce((
    select json_agg(json_build_object('id', b.account_id, 'username', a.display, 'data', b.data,
                                      'crown', b.account_id = champ,
                                      'month_daily', coalesce(m.total, 0), 'month_days', coalesce(m.days, 0)))
      from public.rng_board b
      join public.rng_accounts a on a.id = b.account_id
      left join (select account_id, sum(best_ep) as total, count(*) as days
                   from public.rng_daily
                  where day between date_trunc('month', today)::date and today
                  group by account_id) m on m.account_id = b.account_id), '[]'::json);
end $$;

-- Owner tools (run by hand in the SQL Editor when needed):
--   reset a password:  update public.rng_accounts set pw_hash = extensions.crypt('newpass123', extensions.gen_salt('bf', 10)) where username = 'name';
--   delete a player:   delete from public.rng_accounts where username = 'name';
--   prank a player:    see section 7

-- ============================================================
-- RNGdle v1.0.2 database changes in one go (highscore places, streak crowns, online dot) (safe to run more than once).
-- Written without "select … into" because the Supabase SQL editor mistakes that for creating a table.

-- v1.0.2: server-wide highscore places
create or replace function public.rng_rank(p_token text, p_ep bigint) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  dk text := to_char(now() at time zone 'Europe/Berlin', 'YYYY-MM-DD');
  mk text := to_char(now() at time zone 'Europe/Berlin', 'YYYY-MM');
  r_all int; r_month int; r_day int;
begin
  if public.rng_session(p_token) is null then raise exception 'signed_out'; end if;
  r_all := (select 1 + count(*)
    from public.rng_board b,
         jsonb_array_elements(case when jsonb_typeof(b.data -> 'top_all') = 'array' then b.data -> 'top_all'
                                   else jsonb_build_array(jsonb_build_object('ep', b.data -> 'best_ep')) end) e
   where (e ->> 'ep')::bigint >= p_ep);
  r_month := (select 1 + count(*)
    from public.rng_board b,
         jsonb_array_elements(case when jsonb_typeof(b.data -> 'month' -> 'top') = 'array' then b.data -> 'month' -> 'top'
                                   else jsonb_build_array(jsonb_build_object('ep', b.data -> 'month' -> 'best_ep')) end) e
   where b.data -> 'month' ->> 'key' = mk and (e ->> 'ep')::bigint >= p_ep);
  r_day := (select 1 + count(*)
    from public.rng_board b,
         jsonb_array_elements(case when jsonb_typeof(b.data -> 'day' -> 'top') = 'array' then b.data -> 'day' -> 'top'
                                   else jsonb_build_array(jsonb_build_object('ep', b.data -> 'day' -> 'best_ep')) end) e
   where b.data -> 'day' ->> 'key' = dk and (e ->> 'ep')::bigint >= p_ep);
  return json_build_object('all', r_all, 'month', r_month, 'day', r_day);
end $$;
revoke all on function public.rng_rank(text, bigint) from public;
grant execute on function public.rng_rank(text, bigint) to anon, authenticated;

-- online dot: an open page checks in; the answer lists everyone with the game open (last 100 s)
alter table public.rng_accounts add column if not exists last_seen timestamptz;

drop function if exists public.rng_ping(text, boolean);
create or replace function public.rng_ping(p_token text, p_here boolean default true) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare a uuid := public.rng_session(p_token);
begin
  if a is null then raise exception 'signed_out'; end if;
  update public.rng_accounts set last_seen = case when p_here then now() else null end where id = a;
  if not p_here then return '[]'::json; end if;
  return coalesce((select json_agg(id) from public.rng_accounts where last_seen > now() - interval '100 seconds'), '[]'::json);
end $$;
revoke all on function public.rng_ping(text, boolean) from public;
grant execute on function public.rng_ping(text, boolean) to anon, authenticated;

-- v1.0.3 + v1.0.4: leaderboard with streak crowns (0/1/2) and online flag
create or replace function public.rng_board(p_token text) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  today date := (now() at time zone 'Europe/Berlin')::date;
  champ uuid;
  champ2 uuid;
begin
  if public.rng_session(p_token) is null then raise exception 'signed_out'; end if;
  champ := (select account_id from public.rng_daily where day = today - 1
             order by best_ep desc, reached_at asc limit 1);          -- a tie goes to whoever got there first
  champ2 := (select account_id from public.rng_daily where day = today - 2
              order by best_ep desc, reached_at asc limit 1);
  return coalesce((
    select json_agg(json_build_object('id', b.account_id, 'username', a.display, 'data', b.data,
                                      'crown', b.account_id = champ,
                                      'crowns', case when b.account_id = champ and b.account_id = champ2 then 2
                                                     when b.account_id = champ then 1 else 0 end,
                                      'online', coalesce(a.last_seen > now() - interval '100 seconds', false),
                                      'month_daily', coalesce(m.total, 0), 'month_days', coalesce(m.days, 0)))
      from public.rng_board b
      join public.rng_accounts a on a.id = b.account_id
      left join (select account_id, sum(best_ep) as total, count(*) as days
                   from public.rng_daily
                  where day between date_trunc('month', today)::date and today
                  group by account_id) m on m.account_id = b.account_id), '[]'::json);
end $$;

-- ============================================================
-- RNGdle v1.1.0 database changes in one go (levels). Safe to run more than once.
-- Variables are filled with ":= (select …)" only, because the Supabase SQL editor misreads the other way as creating a table.

-- v1.1.0: the roll cooldown gets shorter with the player's level:
--   10 s · 9 s from level 50 · 8.25 s from level 75 · 7.75 s from level 99.
-- The level comes from the XP in the player's own save (written by their phone, same trust as the leaderboard).
-- The XP numbers must match XP_TABLE in app_template.html (levels 50, 75 and 99).
create or replace function public.rng_roll(p_token text) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  xp numeric;
  cd interval;
  nxt timestamptz;
  rigged int;
begin
  if a is null then raise exception 'signed_out'; end if;
  nxt := (select next_roll_at from public.rng_accounts where id = a);
  if nxt > now() then
    return json_build_object('ok', false, 'wait_ms', greatest(0, ceil(extract(epoch from nxt - now()) * 1000)));
  end if;
  xp := coalesce((select case when jsonb_typeof(data -> 'xp') = 'number' then (data ->> 'xp')::numeric end
                    from public.rng_saves where account_id = a), 0);
  cd := case when xp >= 968000000 then interval '7.75 seconds'     -- level 99
             when xp >= 152000000 then interval '8.25 seconds'     -- level 75
             when xp >= 22700000  then interval '9 seconds'        -- level 50
             else interval '10 seconds' end;
  update public.rng_accounts set next_roll_at = now() + cd where id = a and next_roll_at <= now();
  if not found then                                              -- another roll got there first
    nxt := (select next_roll_at from public.rng_accounts where id = a);
    return json_build_object('ok', false, 'wait_ms', greatest(0, ceil(extract(epoch from nxt - now()) * 1000)));
  end if;
  rigged := (select number from public.rng_pranks where account_id = a and remaining > 0);
  if rigged is not null then                                     -- owner prank: fixed number, doesn't count
    update public.rng_pranks set remaining = remaining - 1 where account_id = a;
    return json_build_object('ok', true, 'number', rigged, 'free', true, 'wait_ms', ceil(extract(epoch from cd) * 1000));
  end if;
  return json_build_object('ok', true, 'number', floor(random() * 1000001)::int, 'wait_ms', ceil(extract(epoch from cd) * 1000));
end $$;
revoke all on function public.rng_roll(text) from public;
grant execute on function public.rng_roll(text) to anon, authenticated;

-- v1.1.0: the owner tool that deleted all scores is gone for good. Levels and scores never reset.
drop function if exists public.rng_reset_all();

-- ============================================================
-- RNGdle v1.1.1 database changes in one go. Safe to run more than once.
-- Variables are filled with ":= (select …)" only, because the Supabase SQL editor misreads the other way as creating a table.

-- v1.1.1: stronger faster-roll upgrades and the new XP table:
--   cooldown 10 s · 9 s from level 50 · 8 s from level 75 · 7 s from level 99.
-- The XP numbers must match XP_TABLE in app_template.html (levels 50, 75 and 99).
create or replace function public.rng_roll(p_token text) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  xp numeric;
  cd interval;
  nxt timestamptz;
  rigged int;
begin
  if a is null then raise exception 'signed_out'; end if;
  nxt := (select next_roll_at from public.rng_accounts where id = a);
  if nxt > now() then
    return json_build_object('ok', false, 'wait_ms', greatest(0, ceil(extract(epoch from nxt - now()) * 1000)));
  end if;
  xp := coalesce((select case when jsonb_typeof(data -> 'xp') = 'number' then (data ->> 'xp')::numeric end
                    from public.rng_saves where account_id = a), 0);
  cd := case when xp >= 565000000 then interval '7 seconds'      -- level 99
             when xp >= 118000000 then interval '8 seconds'      -- level 75
             when xp >= 22100000  then interval '9 seconds'      -- level 50
             else interval '10 seconds' end;
  update public.rng_accounts set next_roll_at = now() + cd where id = a and next_roll_at <= now();
  if not found then                                              -- another roll got there first
    nxt := (select next_roll_at from public.rng_accounts where id = a);
    return json_build_object('ok', false, 'wait_ms', greatest(0, ceil(extract(epoch from nxt - now()) * 1000)));
  end if;
  rigged := (select number from public.rng_pranks where account_id = a and remaining > 0);
  if rigged is not null then                                     -- owner prank: fixed number, doesn't count
    update public.rng_pranks set remaining = remaining - 1 where account_id = a;
    return json_build_object('ok', true, 'number', rigged, 'free', true, 'wait_ms', ceil(extract(epoch from cd) * 1000));
  end if;
  return json_build_object('ok', true, 'number', floor(random() * 1000001)::int, 'wait_ms', ceil(extract(epoch from cd) * 1000));
end $$;
revoke all on function public.rng_roll(text) from public;
grant execute on function public.rng_roll(text) to anon, authenticated;

-- ============================================================
-- RNGdle v1.3.0 database changes in one go (achievements). Safe to run more than once.
-- Variables are filled with ":= (select …)" only, because the Supabase SQL editor misreads the other way as creating a table.

-- Achievements: days won (best roll of a finished day, a tie goes to whoever got there first, same rule as the crowns)
-- and day streaks (days in a row with a daily best saved), all counted from rng_daily. Read-only.
create or replace function public.rng_feats(p_token text) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  today date := (now() at time zone 'Europe/Berlin')::date;
begin
  if a is null then raise exception 'signed_out'; end if;
  return (
    with winners as (
      select distinct on (day) day, account_id from public.rng_daily
       where day < today
       order by day, best_ep desc, reached_at asc),
    won as (select day from winners where account_id = a),
    played as (select day from public.rng_daily where account_id = a),
    wruns as (select count(*) as n from (select day - (row_number() over (order by day))::int as g from won) x group by g),
    pruns as (select max(day) as last, count(*) as n from (select day, day - (row_number() over (order by day))::int as g from played) x group by g)
    select json_build_object(
      'wins', (select count(*) from won),
      'win_streak', coalesce((select max(n) from wruns), 0),
      'play_streak', coalesce((select max(n) from pruns), 0),
      'play_last', (select max(day) from played),
      'play_cur', coalesce((select n from pruns where last >= today - 1 order by last desc limit 1), 0)));
end $$;
revoke all on function public.rng_feats(text) from public;
grant execute on function public.rng_feats(text) to anon, authenticated;

-- ============================================================
-- RNGdle v1.4.0 database changes in one go (Party Potion, Overclock, Autoroller XL). Safe to run more than once.
-- Variables are filled with ":= (select …)" only, because the Supabase SQL editor misreads the other way as creating a table.

-- Party Potion: one party for everybody, kept in the single rng_meta row
alter table public.rng_meta add column if not exists party_until timestamptz;
alter table public.rng_meta add column if not exists party_by uuid;
alter table public.rng_meta add column if not exists party_ids uuid[] not null default '{}';
-- Autoroller / Autoroller XL: when it started, when it ends, seconds between rolls, how many rolls in total, how many were handed out
alter table public.rng_accounts add column if not exists auto_start timestamptz;
alter table public.rng_accounts add column if not exists auto_until timestamptz;
alter table public.rng_accounts add column if not exists auto_done int not null default 0;
alter table public.rng_accounts add column if not exists auto_step int not null default 60;
alter table public.rng_accounts add column if not exists auto_max int not null default 60;

-- Rolls: cooldown 10 s · 9 s from level 50 · 8 s from level 75 · 7 s from level 99 (must match XP_TABLE / PERKS in app_template.html),
-- −1 s with Overclock (shop.oc in the save), and half of that while a party is on.
create or replace function public.rng_roll(p_token text) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  xp numeric;
  oc boolean;
  cd interval;
  nxt timestamptz;
  rigged int;
begin
  if a is null then raise exception 'signed_out'; end if;
  nxt := (select next_roll_at from public.rng_accounts where id = a);
  if nxt > now() then
    return json_build_object('ok', false, 'wait_ms', greatest(0, ceil(extract(epoch from nxt - now()) * 1000)));
  end if;
  xp := coalesce((select case when jsonb_typeof(data -> 'xp') = 'number' then (data ->> 'xp')::numeric end
                    from public.rng_saves where account_id = a), 0);
  oc := coalesce((select (data -> 'shop' ->> 'oc') = '1' from public.rng_saves where account_id = a), false);
  cd := case when xp >= 565000000 then interval '7 seconds'      -- level 99
             when xp >= 118000000 then interval '8 seconds'      -- level 75
             when xp >= 22100000  then interval '9 seconds'      -- level 50
             else interval '10 seconds' end;
  if oc then cd := cd - interval '1 second'; end if;                                   -- Overclock (shop)
  if coalesce((select party_until > now() from public.rng_meta), false) then cd := cd / 2; end if;   -- Party Potion (shop)
  update public.rng_accounts set next_roll_at = now() + cd where id = a and next_roll_at <= now();
  if not found then                                              -- another roll got there first
    nxt := (select next_roll_at from public.rng_accounts where id = a);
    return json_build_object('ok', false, 'wait_ms', greatest(0, ceil(extract(epoch from nxt - now()) * 1000)));
  end if;
  rigged := (select number from public.rng_pranks where account_id = a and remaining > 0);
  if rigged is not null then                                     -- owner prank: fixed number, doesn't count
    update public.rng_pranks set remaining = remaining - 1 where account_id = a;
    return json_build_object('ok', true, 'number', rigged, 'free', true, 'wait_ms', ceil(extract(epoch from cd) * 1000));
  end if;
  return json_build_object('ok', true, 'number', floor(random() * 1000001)::int, 'wait_ms', ceil(extract(epoch from cd) * 1000));
end $$;
revoke all on function public.rng_roll(text) from public;
grant execute on function public.rng_roll(text) to anon, authenticated;

-- Check-in (replaces rng_ping for v1.4.0 pages; rng_ping stays for pages that are still open):
-- the ids of everyone online, and the party. Coming online during a party adds 1 minute (once per player).
create or replace function public.rng_pulse(p_token text, p_here boolean default true) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare a uuid := public.rng_session(p_token); joined boolean := false;
begin
  if a is null then raise exception 'signed_out'; end if;
  update public.rng_accounts set last_seen = case when p_here then now() else null end where id = a;
  if not p_here then return '{}'::json; end if;
  update public.rng_meta set party_until = party_until + interval '1 minute', party_ids = party_ids || a
    where id and party_until > now() and not (a = any(party_ids));
  joined := found;
  return json_build_object(
    'online', coalesce((select json_agg(id) from public.rng_accounts where last_seen > now() - interval '100 seconds'), '[]'::json),
    'joined', joined,
    'party', (select case when m.party_until > now() then json_build_object(
                'left_ms', ceil(extract(epoch from m.party_until - now()) * 1000),
                'by', (select display from public.rng_accounts where id = m.party_by),
                'n', cardinality(m.party_ids),
                'mine', m.party_by = a) end
              from public.rng_meta m where m.id));
end $$;
revoke all on function public.rng_pulse(text, boolean) from public;
grant execute on function public.rng_pulse(text, boolean) to anon, authenticated;

-- Party Potion: 2 minutes + 1 minute for every other player online right now. The price is paid on the phone.
create or replace function public.rng_party_start(p_token text) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare a uuid := public.rng_session(p_token); others int;
begin
  if a is null then raise exception 'signed_out'; end if;
  if coalesce((select party_until > now() from public.rng_meta), false) then raise exception 'party_running'; end if;
  update public.rng_accounts set last_seen = now() where id = a;
  others := (select count(*) from public.rng_accounts where last_seen > now() - interval '100 seconds' and id <> a);
  update public.rng_meta
     set party_until = now() + interval '2 minutes' + others * interval '1 minute',
         party_by = a,
         party_ids = array(select id from public.rng_accounts where last_seen > now() - interval '100 seconds')
   where id;
  return public.rng_pulse(p_token, true);
end $$;
revoke all on function public.rng_party_start(text) from public;
grant execute on function public.rng_party_start(text) to anon, authenticated;

-- Autoroller ('std': every 30 s for 15 min) and Autoroller XL ('xl': every minute for 1 hour), also while the player is offline.
-- The price is paid on the phone. Only one runs at a time.
drop function if exists public.rng_auto_start(text);
create or replace function public.rng_auto_start(p_token text, p_kind text default 'xl') returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare a uuid := public.rng_session(p_token); stp int; mx int;
begin
  if a is null then raise exception 'signed_out'; end if;
  if coalesce((select auto_until > now() from public.rng_accounts where id = a), false) then raise exception 'auto_running'; end if;
  stp := case when p_kind = 'std' then 30 else 60 end;
  mx  := case when p_kind = 'std' then 30 else 60 end;
  update public.rng_accounts set auto_start = now(), auto_until = now() + stp * mx * interval '1 second',
         auto_step = stp, auto_max = mx, auto_done = 0 where id = a;
  return json_build_object('left_ms', stp * mx * 1000);
end $$;
revoke all on function public.rng_auto_start(text, text) from public;
grant execute on function public.rng_auto_start(text, text) to anon, authenticated;

-- Hands out the autoroller's rolls that are due and not handed out yet (numbers picked here, with their Berlin time).
create or replace function public.rng_auto_claim(p_token text) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  st timestamptz; un timestamptz; dn int; due int; lft bigint; stp int; mx int;
begin
  if a is null then raise exception 'signed_out'; end if;
  st := (select auto_start from public.rng_accounts where id = a);
  un := (select auto_until from public.rng_accounts where id = a);
  dn := (select auto_done from public.rng_accounts where id = a);
  stp := (select auto_step from public.rng_accounts where id = a);
  mx := (select auto_max from public.rng_accounts where id = a);
  if st is null then return json_build_object('rolls', '[]'::json, 'left_ms', 0); end if;
  lft := greatest(0, ceil(extract(epoch from un - now()) * 1000));
  due := least(mx, floor(extract(epoch from least(now(), un) - st) / stp)::int);
  if due <= dn then return json_build_object('rolls', '[]'::json, 'left_ms', lft); end if;
  update public.rng_accounts set auto_done = due where id = a and auto_done = dn;     -- two phones claiming at once: only one gets them
  if not found then return json_build_object('rolls', '[]'::json, 'left_ms', lft); end if;
  return json_build_object('left_ms', lft, 'rolls',
    (select json_agg(json_build_object('n', floor(random() * 1000001)::int,
                                       'at', to_char((st + k * stp * interval '1 second') at time zone 'Europe/Berlin', 'YYYY-MM-DD HH24:MI')) order by k)
       from generate_series(dn + 1, due) k));
end $$;
revoke all on function public.rng_auto_claim(text) from public;
grant execute on function public.rng_auto_claim(text) to anon, authenticated;

-- ============================================================
-- RNGdle Pocket v1.4.1 (15.11.2026, extended 16.11.): save versions + a minimum game version.
-- 1. Save versions: every save carries a version number "rev". The server only takes a save whose rev is exactly one higher than the
--    one it holds, so an outdated copy of the game (second phone, Safari + home-screen app, an old tab) can't overwrite newer progress;
--    it gets 'stale_save' and reloads. rng_pulse returns the save's rev, so an outdated copy notices within ~15 s or when it's opened.
-- 2. Minimum game version (rng_meta.min_ver, e.g. 10401 = v1.4.1): pages send their version (p_ver). An older page can't save or roll
--    any more ('update_required') and reloads into the new version; rng_pulse returns min_ver so open pages notice by themselves.
--    Pages from before v1.4.1 send no version: their saves get 'new_season' (they drop their local copy and reload).
--    A release that needs everyone on the new version ends with: update public.rng_meta set min_ver = <version> where id;
-- 3. (16.11. evening) rng_roll gets p_rev: a copy of the game whose save is older than the server's can't roll ('stale', no cooldown
--    used); it loads the newer save first. rng_roll also returns the party, so a party reaches a player with their next roll.
-- 4. Party Potion / Autoroller start in one step (two taps or two phones can't both start and pay) and take a request id p_req:
--    asking again with the same id after a lost answer returns the same start instead of an error; rng_pulse returns the id of the
--    caller's last party (preq) and autoroller (areq) so a phone can tell later whether its start went through and pay for it then.
--    A new autoroller can't start while the last run still has rolls nobody collected ('auto_unclaimed').
-- Safe to run twice. Owner tools that edit a save should add 1 to data.rev (open pages then reload by themselves).

alter table public.rng_meta add column if not exists min_ver int not null default 0;
alter table public.rng_meta add column if not exists party_req text;
alter table public.rng_accounts add column if not exists auto_req text;

-- Internal: a player who shows up during a party joins it (+1 min for everyone, once per player), then the party as the phone sees it.
create or replace function public.rng_party_info(a uuid) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare joined boolean;
begin
  update public.rng_meta set party_until = party_until + interval '1 minute', party_ids = party_ids || a
    where id and party_until > now() and not (a = any(party_ids));
  joined := found;
  return json_build_object('joined', joined,
    'party', (select case when m.party_until > now() then json_build_object(
                'left_ms', ceil(extract(epoch from m.party_until - now()) * 1000),
                'by', (select display from public.rng_accounts where id = m.party_by),
                'n', cardinality(m.party_ids),
                'mine', m.party_by = a) end
              from public.rng_meta m where m.id));
end $$;
revoke all on function public.rng_party_info(uuid) from public, anon, authenticated;

drop function if exists public.rng_save(text, jsonb, jsonb, int);       -- replaced by the version with p_ver
create or replace function public.rng_save(p_token text, p_save jsonb, p_board jsonb, p_season int, p_ver int default null) returns void
  language plpgsql security definer set search_path = public, extensions as $$
declare a uuid := public.rng_session(p_token); d date; today date := (now() at time zone 'Europe/Berlin')::date; ep bigint; nxt int;
begin
  if a is null then raise exception 'signed_out'; end if;
  if p_season is distinct from (select season from public.rng_meta) then raise exception 'new_season'; end if;
  nxt := (p_save ->> 'rev')::int;
  if p_ver is null or nxt is null then raise exception 'new_season'; end if;            -- a page from before v1.4.1: it reloads
  if p_ver < (select min_ver from public.rng_meta) then raise exception 'update_required'; end if;   -- an old version: it reloads, keeps its changes
  if p_save is null or pg_column_size(p_save) > 300000 or pg_column_size(p_board) > 20000 then raise exception 'too_big'; end if;
  insert into public.rng_saves (account_id, data, updated_at) values (a, p_save, now())
    on conflict (account_id) do update set data = excluded.data, updated_at = now()
    where coalesce((public.rng_saves.data ->> 'rev')::int, 0) = nxt - 1;
  if not found then raise exception 'stale_save'; end if;               -- another copy saved in the meantime
  if p_board is not null then
    insert into public.rng_board (account_id, data, updated_at) values (a, p_board, now())
      on conflict (account_id) do update set data = excluded.data, updated_at = now();
    -- remember the day's best (only for today, or yesterday for saves that arrive just after midnight)
    begin
      d := (p_board -> 'day' ->> 'key')::date;
      ep := (p_board -> 'day' ->> 'best_ep')::bigint;
    exception when others then d := null;
    end;
    if d in (today, today - 1) and ep > 0 then
      insert into public.rng_daily (day, account_id, best_ep, best_number) values (d, a, ep, (p_board -> 'day' ->> 'best_number')::int)
        on conflict (day, account_id) do update
          set best_number = case when excluded.best_ep > public.rng_daily.best_ep then excluded.best_number else public.rng_daily.best_number end,
              reached_at  = case when excluded.best_ep > public.rng_daily.best_ep then now() else public.rng_daily.reached_at end,
              best_ep     = greatest(public.rng_daily.best_ep, excluded.best_ep);
    end if;
  end if;
end $$;
revoke all on function public.rng_save(text, jsonb, jsonb, int, int) from public;
grant execute on function public.rng_save(text, jsonb, jsonb, int, int) to anon, authenticated;

drop function if exists public.rng_roll(text);                          -- replaced by the version with p_ver and p_rev
drop function if exists public.rng_roll(text, int);
create or replace function public.rng_roll(p_token text, p_ver int default null, p_rev int default null) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  xp numeric;
  oc boolean;
  cd interval;
  nxt timestamptz;
  rigged int;
  pi json;
begin
  if a is null then raise exception 'signed_out'; end if;
  if p_ver < (select min_ver from public.rng_meta) then raise exception 'update_required'; end if;   -- p_ver null = a v1.4.0 page: still allowed to roll
  if p_rev < coalesce((select (data ->> 'rev')::int from public.rng_saves where account_id = a), 0) then
    return json_build_object('ok', false, 'stale', true);                       -- another copy saved since: load that first (no cooldown used)
  end if;
  pi := public.rng_party_info(a);
  nxt := (select next_roll_at from public.rng_accounts where id = a);
  if nxt > now() then
    return json_build_object('ok', false, 'wait_ms', greatest(0, ceil(extract(epoch from nxt - now()) * 1000)), 'party', pi -> 'party', 'joined', pi -> 'joined');
  end if;
  xp := coalesce((select case when jsonb_typeof(data -> 'xp') = 'number' then (data ->> 'xp')::numeric end
                    from public.rng_saves where account_id = a), 0);
  oc := coalesce((select (data -> 'shop' ->> 'oc') = '1' from public.rng_saves where account_id = a), false);
  cd := case when xp >= 565000000 then interval '7 seconds'      -- level 99
             when xp >= 118000000 then interval '8 seconds'      -- level 75
             when xp >= 22100000  then interval '9 seconds'      -- level 50
             else interval '10 seconds' end;
  if oc then cd := cd - interval '1 second'; end if;                                   -- Overclock (shop)
  if coalesce((select party_until > now() from public.rng_meta), false) then cd := cd / 2; end if;   -- Party Potion (shop)
  update public.rng_accounts set next_roll_at = now() + cd where id = a and next_roll_at <= now();
  if not found then                                              -- another roll got there first
    nxt := (select next_roll_at from public.rng_accounts where id = a);
    return json_build_object('ok', false, 'wait_ms', greatest(0, ceil(extract(epoch from nxt - now()) * 1000)), 'party', pi -> 'party', 'joined', pi -> 'joined');
  end if;
  rigged := (select number from public.rng_pranks where account_id = a and remaining > 0);
  if rigged is not null then                                     -- owner prank: fixed number, doesn't count
    update public.rng_pranks set remaining = remaining - 1 where account_id = a;
    return json_build_object('ok', true, 'number', rigged, 'free', true, 'wait_ms', ceil(extract(epoch from cd) * 1000), 'party', pi -> 'party', 'joined', pi -> 'joined');
  end if;
  return json_build_object('ok', true, 'number', floor(random() * 1000001)::int, 'wait_ms', ceil(extract(epoch from cd) * 1000), 'party', pi -> 'party', 'joined', pi -> 'joined');
end $$;
revoke all on function public.rng_roll(text, int, int) from public;
grant execute on function public.rng_roll(text, int, int) to anon, authenticated;

create or replace function public.rng_pulse(p_token text, p_here boolean default true) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare a uuid := public.rng_session(p_token); pi json;
begin
  if a is null then raise exception 'signed_out'; end if;
  update public.rng_accounts set last_seen = case when p_here then now() else null end where id = a;
  if not p_here then return '{}'::json; end if;
  pi := public.rng_party_info(a);
  return json_build_object(
    'rev', (select coalesce((data ->> 'rev')::int, 0) from public.rng_saves where account_id = a),
    'min_ver', (select min_ver from public.rng_meta where id),
    'online', coalesce((select json_agg(id) from public.rng_accounts where last_seen > now() - interval '100 seconds'), '[]'::json),
    'joined', (pi ->> 'joined')::boolean,
    'party', pi -> 'party',
    'preq', (select party_req from public.rng_meta where id and party_by = a),      -- id of this player's last party start
    'areq', (select auto_req from public.rng_accounts where id = a));               -- id of this player's last autoroller start
end $$;
revoke all on function public.rng_pulse(text, boolean) from public;
grant execute on function public.rng_pulse(text, boolean) to anon, authenticated;

-- Party Potion: starts in one step (only if no party is running); the same p_req again returns the party it already started.
drop function if exists public.rng_party_start(text);
create or replace function public.rng_party_start(p_token text, p_req text default null) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare a uuid := public.rng_session(p_token); others int;
begin
  if a is null then raise exception 'signed_out'; end if;
  if p_req is not null and exists (select 1 from public.rng_meta where id and party_req = p_req and party_by = a) then
    return public.rng_pulse(p_token, true);                         -- asked again after a lost answer: it's already running
  end if;
  update public.rng_accounts set last_seen = now() where id = a;
  others := (select count(*) from public.rng_accounts where last_seen > now() - interval '100 seconds' and id <> a);
  update public.rng_meta
     set party_until = now() + interval '2 minutes' + others * interval '1 minute',
         party_by = a, party_req = p_req,
         party_ids = array(select id from public.rng_accounts where last_seen > now() - interval '100 seconds')
   where id and (party_until is null or party_until <= now());       -- one step: two starts at once can't both get through
  if not found then raise exception 'party_running'; end if;
  return public.rng_pulse(p_token, true);
end $$;
revoke all on function public.rng_party_start(text, text) from public;
grant execute on function public.rng_party_start(text, text) to anon, authenticated;

-- Autoroller: starts in one step, same p_req again = the same run, and not while the last run still has uncollected rolls.
drop function if exists public.rng_auto_start(text, text);
create or replace function public.rng_auto_start(p_token text, p_kind text default 'xl', p_req text default null) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare a uuid := public.rng_session(p_token); stp int; mx int; r public.rng_accounts;
begin
  if a is null then raise exception 'signed_out'; end if;
  r := (select x from public.rng_accounts x where x.id = a);
  if p_req is not null and r.auto_req = p_req then                 -- asked again after a lost answer: it's already running
    return json_build_object('left_ms', greatest(0, ceil(extract(epoch from r.auto_until - now()) * 1000)));
  end if;
  if r.auto_start is not null and r.auto_done < least(r.auto_max, floor(extract(epoch from least(now(), r.auto_until) - r.auto_start) / r.auto_step)::int)
     and r.auto_until <= now() then
    raise exception 'auto_unclaimed';                                -- collect the last run's rolls first (rng_auto_claim)
  end if;
  stp := case when p_kind = 'std' then 30 else 60 end;
  mx  := case when p_kind = 'std' then 30 else 60 end;
  update public.rng_accounts set auto_start = now(), auto_until = now() + stp * mx * interval '1 second',
         auto_step = stp, auto_max = mx, auto_done = 0, auto_req = p_req
   where id = a and (auto_until is null or auto_until <= now());     -- one step: two starts at once can't both get through
  if not found then raise exception 'auto_running'; end if;
  return json_build_object('left_ms', stp * mx * 1000);
end $$;
revoke all on function public.rng_auto_start(text, text, text) from public;
grant execute on function public.rng_auto_start(text, text, text) to anon, authenticated;

-- This release needs everyone on v1.4.1 or newer.
update public.rng_meta set min_ver = greatest(min_ver, 10401) where id;
notify pgrst, 'reload schema';

-- ============================================================
-- RNGdle Pocket v1.4.2 (17.11.2026): weaker faster-roll upgrades at levels 75 and 99.
--   cooldown 10 s · 9 s from level 50 · 8.25 s from level 75 · 7.75 s from level 99 (was 8 s / 7 s),
--   −1 s with Overclock (fastest 6.75 s), and half of that while a party is on.
-- Must match PERKS in app_template.html. Safe to run twice.

create or replace function public.rng_roll(p_token text, p_ver int default null, p_rev int default null) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  xp numeric;
  oc boolean;
  cd interval;
  nxt timestamptz;
  rigged int;
  pi json;
begin
  if a is null then raise exception 'signed_out'; end if;
  if p_ver < (select min_ver from public.rng_meta) then raise exception 'update_required'; end if;   -- p_ver null = a v1.4.0 page: still allowed to roll
  if p_rev < coalesce((select (data ->> 'rev')::int from public.rng_saves where account_id = a), 0) then
    return json_build_object('ok', false, 'stale', true);                       -- another copy saved since: load that first (no cooldown used)
  end if;
  pi := public.rng_party_info(a);
  nxt := (select next_roll_at from public.rng_accounts where id = a);
  if nxt > now() then
    return json_build_object('ok', false, 'wait_ms', greatest(0, ceil(extract(epoch from nxt - now()) * 1000)), 'party', pi -> 'party', 'joined', pi -> 'joined');
  end if;
  xp := coalesce((select case when jsonb_typeof(data -> 'xp') = 'number' then (data ->> 'xp')::numeric end
                    from public.rng_saves where account_id = a), 0);
  oc := coalesce((select (data -> 'shop' ->> 'oc') = '1' from public.rng_saves where account_id = a), false);
  cd := case when xp >= 565000000 then interval '7.75 seconds'   -- level 99
             when xp >= 118000000 then interval '8.25 seconds'   -- level 75
             when xp >= 22100000  then interval '9 seconds'      -- level 50
             else interval '10 seconds' end;
  if oc then cd := cd - interval '1 second'; end if;                                   -- Overclock (shop)
  if coalesce((select party_until > now() from public.rng_meta), false) then cd := cd / 2; end if;   -- Party Potion (shop)
  update public.rng_accounts set next_roll_at = now() + cd where id = a and next_roll_at <= now();
  if not found then                                              -- another roll got there first
    nxt := (select next_roll_at from public.rng_accounts where id = a);
    return json_build_object('ok', false, 'wait_ms', greatest(0, ceil(extract(epoch from nxt - now()) * 1000)), 'party', pi -> 'party', 'joined', pi -> 'joined');
  end if;
  rigged := (select number from public.rng_pranks where account_id = a and remaining > 0);
  if rigged is not null then                                     -- owner prank: fixed number, doesn't count
    update public.rng_pranks set remaining = remaining - 1 where account_id = a;
    return json_build_object('ok', true, 'number', rigged, 'free', true, 'wait_ms', ceil(extract(epoch from cd) * 1000), 'party', pi -> 'party', 'joined', pi -> 'joined');
  end if;
  return json_build_object('ok', true, 'number', floor(random() * 1000001)::int, 'wait_ms', ceil(extract(epoch from cd) * 1000), 'party', pi -> 'party', 'joined', pi -> 'joined');
end $$;
revoke all on function public.rng_roll(text, int, int) from public;
grant execute on function public.rng_roll(text, int, int) to anon, authenticated;

-- This release needs everyone on v1.4.2 or newer (old pages would still sell at the old prices).
update public.rng_meta set min_ver = greatest(min_ver, 10402) where id;
notify pgrst, 'reload schema';

-- ============================================================================
-- RNGdle v1.5.0: Mythic messages + reactions
-- A Mythic roll is announced to everyone online (via the 15 s check-in, rng_pulse);
-- other players can send a reaction (for now only "jerry"), which the roller gets at their next check-in.
-- Safe to run twice.
-- ============================================================================

create table if not exists public.rng_events (
  id         bigserial primary key,
  at         timestamptz not null default now(),
  account_id uuid not null references public.rng_accounts(id) on delete cascade,
  n          int not null check (n between 0 and 1000000),
  ep         numeric not null,
  prism      boolean not null default false,
  roll       int
);
alter table public.rng_events enable row level security;
revoke all on public.rng_events from anon, authenticated;
create index if not exists rng_events_at on public.rng_events (at);

create table if not exists public.rng_reacts (
  id         bigserial primary key,
  at         timestamptz not null default now(),
  event_id   bigint not null references public.rng_events(id) on delete cascade,
  from_id    uuid not null references public.rng_accounts(id) on delete cascade,
  kind       text not null check (kind in ('jerry')),
  unique (event_id, from_id)
);
alter table public.rng_reacts enable row level security;
revoke all on public.rng_reacts from anon, authenticated;
revoke all on sequence public.rng_events_id_seq, public.rng_reacts_id_seq from anon, authenticated;

-- The phone announces its own Mythic roll (once per roll number).
create or replace function public.rng_shout(p_token text, p_n int, p_ep numeric, p_prism boolean default false, p_roll int default null) returns json
  language plpgsql security definer set search_path = public as $$
declare a uuid := public.rng_session(p_token);
begin
  if a is null then raise exception 'signed_out'; end if;
  delete from public.rng_events where at < now() - interval '1 day';
  if p_roll is not null and exists (select 1 from public.rng_events where account_id = a and roll = p_roll) then return json_build_object('ok', true); end if;
  insert into public.rng_events (account_id, n, ep, prism, roll) values (a, p_n, coalesce(p_ep, 0), coalesce(p_prism, false), p_roll);
  return json_build_object('ok', true);
end $$;
revoke all on function public.rng_shout(text, int, numeric, boolean, int) from public;
grant execute on function public.rng_shout(text, int, numeric, boolean, int) to anon, authenticated;

-- React to someone else's announced roll (one reaction per player and roll, within 10 minutes).
create or replace function public.rng_react(p_token text, p_event bigint, p_kind text default 'jerry') returns json
  language plpgsql security definer set search_path = public as $$
declare a uuid := public.rng_session(p_token); owner uuid;
begin
  if a is null then raise exception 'signed_out'; end if;
  owner := (select account_id from public.rng_events where id = p_event and at > now() - interval '10 minutes');
  if owner is null then return json_build_object('ok', false, 'error', 'old'); end if;
  if owner = a then return json_build_object('ok', false, 'error', 'own'); end if;
  if p_kind is distinct from 'jerry' then return json_build_object('ok', false, 'error', 'kind'); end if;
  insert into public.rng_reacts (event_id, from_id, kind) values (p_event, a, p_kind) on conflict (event_id, from_id) do nothing;
  return json_build_object('ok', true);
end $$;
revoke all on function public.rng_react(text, bigint, text) from public;
grant execute on function public.rng_react(text, bigint, text) to anon, authenticated;

-- Check-in, now also with new Mythic messages (ev, after p_ev) and reactions to my rolls (rx, after p_rx).
-- p_ev / p_rx null (first check-in of a page): only the current max ids (evmax / rxmax), no old messages.
drop function if exists public.rng_pulse(text, boolean);
create or replace function public.rng_pulse(p_token text, p_here boolean default true, p_ev bigint default null, p_rx bigint default null) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare a uuid := public.rng_session(p_token); pi json;
begin
  if a is null then raise exception 'signed_out'; end if;
  update public.rng_accounts set last_seen = case when p_here then now() else null end where id = a;
  if not p_here then return '{}'::json; end if;
  pi := public.rng_party_info(a);
  return json_build_object(
    'rev', (select coalesce((data ->> 'rev')::int, 0) from public.rng_saves where account_id = a),
    'min_ver', (select min_ver from public.rng_meta where id),
    'online', coalesce((select json_agg(id) from public.rng_accounts where last_seen > now() - interval '100 seconds'), '[]'::json),
    'joined', (pi ->> 'joined')::boolean,
    'party', pi -> 'party',
    'preq', (select party_req from public.rng_meta where id and party_by = a),      -- id of this player's last party start
    'areq', (select auto_req from public.rng_accounts where id = a),                -- id of this player's last autoroller start
    'evmax', (select coalesce(max(id), 0) from public.rng_events),
    'rxmax', (select coalesce(max(id), 0) from public.rng_reacts),
    'ev', case when p_ev is null then '[]'::json else coalesce((select json_agg(x order by x.id) from (
        select e.id, e.account_id as uid, ac.display as by, e.n, e.ep, e.prism
        from public.rng_events e join public.rng_accounts ac on ac.id = e.account_id
        where e.id > p_ev and e.account_id <> a and e.at > now() - interval '2 minutes'
        order by e.id limit 5) x), '[]'::json) end,
    'rx', case when p_rx is null then '[]'::json else coalesce((select json_agg(y order by y.id) from (
        select r.id, ac.display as by, r.kind, e.n
        from public.rng_reacts r join public.rng_events e on e.id = r.event_id join public.rng_accounts ac on ac.id = r.from_id
        where r.id > p_rx and e.account_id = a and r.at > now() - interval '10 minutes'
        order by r.id limit 10) y), '[]'::json) end);
end $$;
revoke all on function public.rng_pulse(text, boolean, bigint, bigint) from public;
grant execute on function public.rng_pulse(text, boolean, bigint, bigint) to anon, authenticated;

-- This release needs everyone on v1.5.0 or newer (Mythic messages, new check-in).
update public.rng_meta set min_ver = greatest(min_ver, 10500) where id;
notify pgrst, 'reload schema';

-- ============================================================================
-- RNGdle v1.6.0: Raid "The Gibbler" + Prestige (Time Machine) + longer Autorollers + reactions (Hampter, Bobert, Gibbler, Trash rolls)
-- Gibbler parts are found server-wide (no duplicates). All 6 summon him until next Monday 0:00 (Berlin).
-- Raid rolls have their own cooldown (Faster Rolls + Overclock, no level perks) and their own board.
-- Not defeated by Monday 0:00 = he escapes, no loot. Defeated = parts drop again (same week).
-- Safe to run twice.
-- ============================================================================

alter table public.rng_accounts add column if not exists next_raid_at timestamptz not null default now();

create table if not exists public.rng_raids (
  id         bigserial primary key,
  wk         date not null,                                  -- Monday (Berlin) of the week
  boss       text not null default 'gibbler',
  hp         int not null default 20457,                     -- ~5,000 rolls with no upgrades (avg 4.09 dmg/roll)
  dmg        int not null default 0,                         -- damage done so far (heals lower it, never below 0)
  starter    uuid references public.rng_accounts(id) on delete set null,   -- found the last part
  spawned_at timestamptz,
  ends_at    timestamptz,
  won_at     timestamptz,
  final_by   uuid references public.rng_accounts(id) on delete set null
);
alter table public.rng_raids alter column hp set default 20457;     -- (Nico 24.11.: 5,000 rolls, was 38094)
create index if not exists rng_raids_wk on public.rng_raids (wk, id desc);
alter table public.rng_raids enable row level security;

create table if not exists public.rng_raid_parts (
  raid_id    bigint not null references public.rng_raids(id) on delete cascade,
  part       text not null,
  account_id uuid references public.rng_accounts(id) on delete set null,
  req        text,
  at         timestamptz not null default now(),
  primary key (raid_id, part)
);
alter table public.rng_raid_parts enable row level security;

create table if not exists public.rng_raid_fighters (
  raid_id    bigint not null references public.rng_raids(id) on delete cascade,
  account_id uuid not null references public.rng_accounts(id) on delete cascade,
  rolls      int not null default 0,
  dmg        int not null default 0,
  best_ep    numeric not null default 0,
  best_n     int,
  best_at    timestamptz,
  primary key (raid_id, account_id)
);
alter table public.rng_raid_fighters enable row level security;

create table if not exists public.rng_raid_top (             -- top 25 EP rolls per boss
  id         bigserial primary key,
  raid_id    bigint not null references public.rng_raids(id) on delete cascade,
  account_id uuid not null references public.rng_accounts(id) on delete cascade,
  n          int not null,
  ep         numeric not null,
  at         timestamptz not null default now()
);
create index if not exists rng_raid_top_r on public.rng_raid_top (raid_id, ep desc);
alter table public.rng_raid_top enable row level security;

create or replace function public.rng_wk() returns date language sql stable as $$
  select date_trunc('week', now() at time zone 'Europe/Berlin')::date $$;

-- The newest raid of this week as json (null if none yet). fight = summoned, not beaten, not over.
create or replace function public.rng_raid_info(a uuid) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare rid bigint := (select id from public.rng_raids where wk = public.rng_wk() order by id desc limit 1);
begin
  if rid is null then return null; end if;
  return (select json_build_object(
    'id', r.id, 'boss', r.boss, 'hp', r.hp, 'dmg', r.dmg,
    'parts', coalesce((select json_agg(p.part order by p.at) from public.rng_raid_parts p where p.raid_id = r.id), '[]'::json),
    'fight', r.spawned_at is not null and r.won_at is null and now() < r.ends_at,
    'spawned', case when r.spawned_at is null then null else floor(extract(epoch from r.spawned_at) * 1000) end,
    'ends', case when r.ends_at is null then null else floor(extract(epoch from r.ends_at) * 1000) end,
    'won', r.won_at is not null,
    'starter', (select display from public.rng_accounts where id = r.starter),
    'beaten', (select count(*) from public.rng_raids x where x.wk = r.wk and x.won_at is not null),
    'mine', (select json_build_object('rolls', f.rolls, 'dmg', f.dmg) from public.rng_raid_fighters f where f.raid_id = r.id and f.account_id = a))
    from public.rng_raids r where r.id = rid);
end $$;
revoke all on function public.rng_raid_info(uuid) from public, anon, authenticated;

create or replace function public.rng_raid_state(p_token text) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare a uuid := public.rng_session(p_token);
begin
  if a is null then raise exception 'signed_out'; end if;
  return public.rng_raid_info(a);
end $$;
revoke all on function public.rng_raid_state(text) from public;
grant execute on function public.rng_raid_state(text) to anon, authenticated;

-- A part dropped on this phone (1/1000 per roll × Archeologist, only after the weekly server quest is done; the phone checks that).
-- The server picks one of the missing parts. The 6th part summons the Gibbler. p_req makes a retry safe.
create or replace function public.rng_raid_part(p_token text, p_req text) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  w date := public.rng_wk();
  rid bigint;
  pt text;
  cnt int;
begin
  if a is null then raise exception 'signed_out'; end if;
  perform pg_advisory_xact_lock(6661);
  pt := (select part from public.rng_raid_parts where req = p_req and account_id = a);
  if pt is not null then
    return json_build_object('ok', true, 'part', pt, 'again', true, 'raid', public.rng_raid_info(a));
  end if;
  rid := (select id from public.rng_raids where wk = w order by id desc limit 1);
  if rid is null or (select won_at is not null from public.rng_raids where id = rid) then
    insert into public.rng_raids (wk) values (w);
    rid := (select id from public.rng_raids where wk = w order by id desc limit 1);
  end if;
  if (select spawned_at is not null from public.rng_raids where id = rid) then
    return json_build_object('ok', false, 'raid', public.rng_raid_info(a));      -- he's already here
  end if;
  pt := (select x from unnest(array['fart', 'brain', 'beans', 'poop', 'tail', 'head']) x
         where x not in (select part from public.rng_raid_parts where raid_id = rid) order by random() limit 1);
  insert into public.rng_raid_parts (raid_id, part, account_id, req) values (rid, pt, a, p_req);
  cnt := (select count(*) from public.rng_raid_parts where raid_id = rid);
  if cnt >= 6 then
    update public.rng_raids set spawned_at = now(), starter = a,
      ends_at = ((w + 7)::timestamp at time zone 'Europe/Berlin') where id = rid;
  end if;
  return json_build_object('ok', true, 'part', pt, 'summoned', cnt >= 6, 'raid', public.rng_raid_info(a));
end $$;
revoke all on function public.rng_raid_part(text, text) from public;
grant execute on function public.rng_raid_part(text, text) to anon, authenticated;

-- A raid roll: own cooldown (10 s − Faster Rolls − Overclock, halved in a party), More Rolls = several numbers
-- (the phone keeps the best). Upgrade levels come from the save (data.up).
create or replace function public.rng_raid_roll(p_token text, p_ver int default null, p_rev int default null) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  sv jsonb;
  fr int; mr int;
  cd numeric;
  nxt timestamptz;
  k int;
  u numeric;
  pi json;
begin
  if a is null then raise exception 'signed_out'; end if;
  if p_ver < (select min_ver from public.rng_meta) then raise exception 'update_required'; end if;
  sv := (select data from public.rng_saves where account_id = a);
  if p_rev < coalesce((sv ->> 'rev')::int, 0) then return json_build_object('ok', false, 'stale', true); end if;
  if not coalesce((select r.spawned_at is not null and r.won_at is null and now() < r.ends_at
                   from public.rng_raids r where r.wk = public.rng_wk() order by r.id desc limit 1), false) then
    return json_build_object('ok', false, 'over', true, 'raid', public.rng_raid_info(a));
  end if;
  pi := public.rng_party_info(a);
  nxt := (select next_raid_at from public.rng_accounts where id = a);
  if nxt > now() then
    return json_build_object('ok', false, 'wait_ms', greatest(0, ceil(extract(epoch from nxt - now()) * 1000)), 'party', pi -> 'party', 'joined', pi -> 'joined');
  end if;
  fr := least(10, greatest(0, coalesce((sv -> 'up' ->> 'fr')::int, 0)));
  mr := least(10, greatest(0, coalesce((sv -> 'up' ->> 'mr')::int, 0)));
  cd := 10 - (array[0, 1, 1.5, 2, 2.5, 3.5, 4, 4.5, 5, 6, 7.5])[fr + 1];           -- Faster Rolls I–X
  if (sv -> 'shop' ->> 'oc') = '1' then cd := cd - 1; end if;                          -- Overclock
  if coalesce((select party_until > now() from public.rng_meta), false) then cd := cd / 2; end if;   -- Party Potion
  update public.rng_accounts set next_raid_at = now() + make_interval(secs => cd) where id = a and next_raid_at <= now();
  if not found then
    nxt := (select next_raid_at from public.rng_accounts where id = a);
    return json_build_object('ok', false, 'wait_ms', greatest(0, ceil(extract(epoch from nxt - now()) * 1000)), 'party', pi -> 'party', 'joined', pi -> 'joined');
  end if;
  -- More Rolls I–X: 25/50/75 % Double · Double · 25/50/75 % Triple · Triple · 50 % Quadruple · 4 rolls
  u := random();
  k := case mr when 0 then 1 when 1 then 1 + (u < 0.25)::int when 2 then 1 + (u < 0.5)::int when 3 then 1 + (u < 0.75)::int
               when 4 then 2 when 5 then 2 + (u < 0.25)::int when 6 then 2 + (u < 0.5)::int when 7 then 2 + (u < 0.75)::int
               when 8 then 3 when 9 then 3 + (u < 0.5)::int else 4 end;
  return json_build_object('ok', true,
    'numbers', (select json_agg(floor(random() * 1000001)::int) from generate_series(1, k)),
    'wait_ms', ceil(cd * 1000), 'party', pi -> 'party', 'joined', pi -> 'joined');
end $$;
revoke all on function public.rng_raid_roll(text, int, int) from public;
grant execute on function public.rng_raid_roll(text, int, int) to anon, authenticated;

-- The phone scored a raid roll: damage (negative = heal) goes on the boss, the roll on the boss board.
create or replace function public.rng_raid_hit(p_token text, p_raid bigint, p_n int, p_ep numeric, p_dmg int) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  d int := least(200, greatest(-200, coalesce(p_dmg, 0)));
  fin boolean := false;
begin
  if a is null then raise exception 'signed_out'; end if;
  perform 1 from public.rng_raids where id = p_raid for update;
  if not coalesce((select spawned_at is not null and won_at is null and now() < ends_at from public.rng_raids where id = p_raid), false) then
    return json_build_object('ok', false, 'raid', public.rng_raid_info(a));
  end if;
  update public.rng_raids set dmg = greatest(0, least(hp, dmg + d)) where id = p_raid;
  if (select dmg >= hp from public.rng_raids where id = p_raid) then
    update public.rng_raids set won_at = now(), final_by = a where id = p_raid;
    fin := true;
  end if;
  insert into public.rng_raid_fighters (raid_id, account_id, rolls, dmg, best_ep, best_n, best_at)
    values (p_raid, a, 1, d, p_ep, p_n, now())
    on conflict (raid_id, account_id) do update set rolls = rng_raid_fighters.rolls + 1, dmg = rng_raid_fighters.dmg + d,
      best_ep = greatest(rng_raid_fighters.best_ep, excluded.best_ep),
      best_n = case when excluded.best_ep > rng_raid_fighters.best_ep then excluded.best_n else rng_raid_fighters.best_n end,
      best_at = case when excluded.best_ep > rng_raid_fighters.best_ep then excluded.best_at else rng_raid_fighters.best_at end;
  if (select count(*) < 25 or min(ep) < p_ep from (select ep from public.rng_raid_top where raid_id = p_raid order by ep desc limit 25) t) then
    insert into public.rng_raid_top (raid_id, account_id, n, ep) values (p_raid, a, p_n, p_ep);
    delete from public.rng_raid_top where raid_id = p_raid and id not in
      (select id from public.rng_raid_top where raid_id = p_raid order by ep desc, id limit 25);
  end if;
  return json_build_object('ok', true, 'final', fin, 'raid', public.rng_raid_info(a));
end $$;
revoke all on function public.rng_raid_hit(text, bigint, int, numeric, int) from public;
grant execute on function public.rng_raid_hit(text, bigint, int, numeric, int) to anon, authenticated;

-- Boss board: top 25 rolls since he spawned + everyone who fought (rolls, damage).
create or replace function public.rng_raid_board(p_token text, p_raid bigint) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare a uuid := public.rng_session(p_token);
begin
  if a is null then raise exception 'signed_out'; end if;
  return json_build_object(
    'top', coalesce((select json_agg(json_build_object('uid', t.account_id, 'by', ac.display, 'n', t.n, 'ep', t.ep) order by t.ep desc, t.id)
                     from public.rng_raid_top t join public.rng_accounts ac on ac.id = t.account_id where t.raid_id = p_raid), '[]'::json),
    'fighters', coalesce((select json_agg(json_build_object('uid', f.account_id, 'by', ac.display, 'rolls', f.rolls, 'dmg', f.dmg) order by f.dmg desc)
                     from public.rng_raid_fighters f join public.rng_accounts ac on ac.id = f.account_id where f.raid_id = p_raid), '[]'::json));
end $$;
revoke all on function public.rng_raid_board(text, bigint) from public;
grant execute on function public.rng_raid_board(text, bigint) to anon, authenticated;

-- Loot of beaten bosses (last 14 days) for this player: 1 box for taking part, +1 each for starter (last part),
-- most rolls, best roll, final hit. The phone keeps which raids it already claimed (save: raid.got).
create or replace function public.rng_raid_loot(p_token text) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare a uuid := public.rng_session(p_token);
begin
  if a is null then raise exception 'signed_out'; end if;
  return coalesce((select json_agg(x order by x.id) from (
    select r.id, r.boss,
      (exists (select 1 from public.rng_raid_fighters f where f.raid_id = r.id and f.account_id = a) or r.starter = a) as part,
      r.starter = a as starter,
      a = (select f.account_id from public.rng_raid_fighters f where f.raid_id = r.id order by f.rolls desc, f.dmg desc limit 1) as most,
      a = (select f.account_id from public.rng_raid_fighters f where f.raid_id = r.id order by f.best_ep desc, f.best_at limit 1) as best,
      r.final_by = a as final
    from public.rng_raids r
    where r.won_at > now() - interval '14 days'
      and (r.starter = a or exists (select 1 from public.rng_raid_fighters f where f.raid_id = r.id and f.account_id = a))) x), '[]'::json);
end $$;
revoke all on function public.rng_raid_loot(text) from public;
grant execute on function public.rng_raid_loot(text) to anon, authenticated;

-- Trash rolls are announced too (1.6), so they can be reacted to. rng_pulse below sends e.trash.
alter table public.rng_events add column if not exists trash boolean not null default false;
drop function if exists public.rng_shout(text, int, numeric, boolean, int);
create or replace function public.rng_shout(p_token text, p_n int, p_ep numeric, p_prism boolean default false, p_roll int default null, p_trash boolean default false) returns json
  language plpgsql security definer set search_path = public as $$
declare a uuid := public.rng_session(p_token);
begin
  if a is null then raise exception 'signed_out'; end if;
  delete from public.rng_events where at < now() - interval '1 day';
  if p_roll is not null and exists (select 1 from public.rng_events where account_id = a and roll = p_roll) then return json_build_object('ok', true); end if;
  insert into public.rng_events (account_id, n, ep, prism, roll, trash) values (a, p_n, coalesce(p_ep, 0), coalesce(p_prism, false), p_roll, coalesce(p_trash, false));
  return json_build_object('ok', true);
end $$;
revoke all on function public.rng_shout(text, int, numeric, boolean, int, boolean) from public;
grant execute on function public.rng_shout(text, int, numeric, boolean, int, boolean) to anon, authenticated;

-- Check-in: + raid state
create or replace function public.rng_pulse(p_token text, p_here boolean default true, p_ev bigint default null, p_rx bigint default null) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare a uuid := public.rng_session(p_token); pi json;
begin
  if a is null then raise exception 'signed_out'; end if;
  update public.rng_accounts set last_seen = case when p_here then now() else null end where id = a;
  if not p_here then return '{}'::json; end if;
  pi := public.rng_party_info(a);
  return json_build_object(
    'rev', (select coalesce((data ->> 'rev')::int, 0) from public.rng_saves where account_id = a),
    'min_ver', (select min_ver from public.rng_meta where id),
    'online', coalesce((select json_agg(id) from public.rng_accounts where last_seen > now() - interval '100 seconds'), '[]'::json),
    'joined', (pi ->> 'joined')::boolean,
    'party', pi -> 'party',
    'preq', (select party_req from public.rng_meta where id and party_by = a),
    'areq', (select auto_req from public.rng_accounts where id = a),
    'evmax', (select coalesce(max(id), 0) from public.rng_events),
    'rxmax', (select coalesce(max(id), 0) from public.rng_reacts),
    'raid', public.rng_raid_info(a),
    'ev', case when p_ev is null then '[]'::json else coalesce((select json_agg(x order by x.id) from (
        select e.id, e.account_id as uid, ac.display as by, e.n, e.ep, e.prism, e.trash
        from public.rng_events e join public.rng_accounts ac on ac.id = e.account_id
        where e.id > p_ev and e.account_id <> a and e.at > now() - interval '2 minutes'
        order by e.id limit 5) x), '[]'::json) end,
    'rx', case when p_rx is null then '[]'::json else coalesce((select json_agg(y order by y.id) from (
        select r.id, ac.display as by, r.kind, e.n
        from public.rng_reacts r join public.rng_events e on e.id = r.event_id join public.rng_accounts ac on ac.id = r.from_id
        where r.id > p_rx and e.account_id = a and r.at > now() - interval '10 minutes'
        order by r.id limit 10) y), '[]'::json) end);
end $$;
revoke all on function public.rng_pulse(text, boolean, bigint, bigint) from public;
grant execute on function public.rng_pulse(text, boolean, bigint, bigint) to anon, authenticated;

-- Prestige (Time Machine): max level 90 + data.pres (up to 100); the phone sets XP to 0, everything reached stays.
-- Cooldown by highest level ever reached (= max(level, 89 + pres)): 10 s · 9 s lv 50 · 8.25 s lv 75 · −0.1 s per level 90–99
-- · 6.25 s lv 100 (the lv 99 perk is gone) · −1 s Overclock · half in a party. Must match lvCd() / PERKS in app_template.html.
create or replace function public.rng_roll(p_token text, p_ver int default null, p_rev int default null) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  sv jsonb;
  xp numeric;
  pr int;
  lv int;
  ms int;
  cd interval;
  nxt timestamptz;
  rigged int;
  pi json;
begin
  if a is null then raise exception 'signed_out'; end if;
  if p_ver < (select min_ver from public.rng_meta) then raise exception 'update_required'; end if;
  sv := (select data from public.rng_saves where account_id = a);
  if p_rev < coalesce((sv ->> 'rev')::int, 0) then
    return json_build_object('ok', false, 'stale', true);                       -- another copy saved since: load that first (no cooldown used)
  end if;
  pi := public.rng_party_info(a);
  nxt := (select next_roll_at from public.rng_accounts where id = a);
  if nxt > now() then
    return json_build_object('ok', false, 'wait_ms', greatest(0, ceil(extract(epoch from nxt - now()) * 1000)), 'party', pi -> 'party', 'joined', pi -> 'joined');
  end if;
  xp := case when jsonb_typeof(sv -> 'xp') = 'number' then (sv ->> 'xp')::numeric else 0 end;
  pr := case when jsonb_typeof(sv -> 'pres') = 'number' then least(10, greatest(0, floor((sv ->> 'pres')::numeric)::int)) else 0 end;
  lv := (select count(*) from unnest(array[22100000, 118000000, 312000000, 333000000, 356000000, 380000000, 406000000, 433000000,
                                           463000000, 495000000, 529000000, 565000000, 604000000]) t where xp >= t);
  lv := (array[1, 50, 75, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100])[lv + 1];    -- only the levels that change the speed
  lv := least(lv, 90 + pr);                                                         -- level cap
  if pr > 0 then lv := greatest(lv, 89 + pr); end if;                              -- highest level ever reached
  ms := case when lv >= 100 then 6250 when lv >= 90 then 8250 - 100 * (lv - 89) when lv >= 75 then 8250 when lv >= 50 then 9000 else 10000 end;
  if (sv -> 'shop' ->> 'oc') = '1' then ms := ms - 1000; end if;                       -- Overclock (shop)
  cd := make_interval(secs => ms / 1000.0);
  if coalesce((select party_until > now() from public.rng_meta), false) then cd := cd / 2; end if;   -- Party Potion (shop)
  update public.rng_accounts set next_roll_at = now() + cd where id = a and next_roll_at <= now();
  if not found then                                              -- another roll got there first
    nxt := (select next_roll_at from public.rng_accounts where id = a);
    return json_build_object('ok', false, 'wait_ms', greatest(0, ceil(extract(epoch from nxt - now()) * 1000)), 'party', pi -> 'party', 'joined', pi -> 'joined');
  end if;
  rigged := (select number from public.rng_pranks where account_id = a and remaining > 0);
  if rigged is not null then                                     -- owner prank: fixed number, doesn't count
    update public.rng_pranks set remaining = remaining - 1 where account_id = a;
    return json_build_object('ok', true, 'number', rigged, 'free', true, 'wait_ms', ceil(extract(epoch from cd) * 1000), 'party', pi -> 'party', 'joined', pi -> 'joined');
  end if;
  return json_build_object('ok', true, 'number', floor(random() * 1000001)::int, 'wait_ms', ceil(extract(epoch from cd) * 1000), 'party', pi -> 'party', 'joined', pi -> 'joined');
end $$;
revoke all on function public.rng_roll(text, int, int) from public;
grant execute on function public.rng_roll(text, int, int) to anon, authenticated;

-- Autoroller (1.6): 1 h (a roll every 30 s = 120 rolls), Autoroller XL 4 h (a roll every minute = 240 rolls). Was 15 min / 1 h.
-- Same as v1.4.1 otherwise: one step, same p_req again = the same run, not while the last run still has uncollected rolls.
create or replace function public.rng_auto_start(p_token text, p_kind text default 'xl', p_req text default null) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare a uuid := public.rng_session(p_token); stp int; mx int; r public.rng_accounts;
begin
  if a is null then raise exception 'signed_out'; end if;
  r := (select x from public.rng_accounts x where x.id = a);
  if p_req is not null and r.auto_req = p_req then                 -- asked again after a lost answer: it's already running
    return json_build_object('left_ms', greatest(0, ceil(extract(epoch from r.auto_until - now()) * 1000)));
  end if;
  if r.auto_start is not null and r.auto_done < least(r.auto_max, floor(extract(epoch from least(now(), r.auto_until) - r.auto_start) / r.auto_step)::int)
     and r.auto_until <= now() then
    raise exception 'auto_unclaimed';                                -- collect the last run's rolls first (rng_auto_claim)
  end if;
  stp := case when p_kind = 'std' then 30 else 60 end;
  mx  := case when p_kind = 'std' then 120 else 240 end;
  update public.rng_accounts set auto_start = now(), auto_until = now() + stp * mx * interval '1 second',
         auto_step = stp, auto_max = mx, auto_done = 0, auto_req = p_req
   where id = a and (auto_until is null or auto_until <= now());     -- one step: two starts at once can't both get through
  if not found then raise exception 'auto_running'; end if;
  return json_build_object('left_ms', stp * mx * 1000);
end $$;
revoke all on function public.rng_auto_start(text, text, text) from public;
grant execute on function public.rng_auto_start(text, text, text) to anon, authenticated;

-- Reactions (1.6): Jerry, Hampter, Bobert (everyone), Gibbler (raid loot: needs "rx:gibbler" in the save's owned list).
alter table public.rng_reacts drop constraint if exists rng_reacts_kind_check;
alter table public.rng_reacts add constraint rng_reacts_kind_check check (kind in ('jerry', 'hampter', 'bobert', 'gibbler'));
create or replace function public.rng_react(p_token text, p_event bigint, p_kind text default 'jerry') returns json
  language plpgsql security definer set search_path = public as $$
declare a uuid := public.rng_session(p_token); owner uuid;
begin
  if a is null then raise exception 'signed_out'; end if;
  owner := (select account_id from public.rng_events where id = p_event and at > now() - interval '10 minutes');
  if owner is null then return json_build_object('ok', false, 'error', 'old'); end if;
  if owner = a then return json_build_object('ok', false, 'error', 'own'); end if;
  if p_kind is null or p_kind not in ('jerry', 'hampter', 'bobert', 'gibbler') then return json_build_object('ok', false, 'error', 'kind'); end if;
  if p_kind = 'gibbler' and not coalesce((select (data -> 'owned') ? ('rx:' || p_kind) from public.rng_saves where account_id = a), false) then
    return json_build_object('ok', false, 'error', 'kind');
  end if;
  insert into public.rng_reacts (event_id, from_id, kind) values (p_event, a, p_kind) on conflict (event_id, from_id) do nothing;
  return json_build_object('ok', true);
end $$;
revoke all on function public.rng_react(text, bigint, text) from public;
grant execute on function public.rng_react(text, bigint, text) to anon, authenticated;

-- This release needs everyone on v1.6.0 or newer.
update public.rng_meta set min_ver = greatest(min_ver, 10600) where id;
notify pgrst, 'reload schema';

-- ============================================================================
-- RNGdle Pocket v1.6.1 (part 1): who found each Gibbler part.
-- rng_raid_info gets 'found' = { part: { by, uid } }. Old app versions ignore it. Safe to run twice.
-- ============================================================================

create or replace function public.rng_raid_info(a uuid) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare rid bigint := (select id from public.rng_raids where wk = public.rng_wk() order by id desc limit 1);
begin
  if rid is null then return null; end if;
  return (select json_build_object(
    'id', r.id, 'boss', r.boss, 'hp', r.hp, 'dmg', r.dmg,
    'parts', coalesce((select json_agg(p.part order by p.at) from public.rng_raid_parts p where p.raid_id = r.id), '[]'::json),
    'found', coalesce((select json_object_agg(p.part, json_build_object('by', ac.display, 'uid', p.account_id)) from public.rng_raid_parts p
                       left join public.rng_accounts ac on ac.id = p.account_id where p.raid_id = r.id), '{}'::json),
    'fight', r.spawned_at is not null and r.won_at is null and now() < r.ends_at,
    'spawned', case when r.spawned_at is null then null else floor(extract(epoch from r.spawned_at) * 1000) end,
    'ends', case when r.ends_at is null then null else floor(extract(epoch from r.ends_at) * 1000) end,
    'won', r.won_at is not null,
    'starter', (select display from public.rng_accounts where id = r.starter),
    'beaten', (select count(*) from public.rng_raids x where x.wk = r.wk and x.won_at is not null),
    'mine', (select json_build_object('rolls', f.rolls, 'dmg', f.dmg) from public.rng_raid_fighters f where f.raid_id = r.id and f.account_id = a))
    from public.rng_raids r where r.id = rid);
end $$;
revoke all on function public.rng_raid_info(uuid) from public, anon, authenticated;

-- ============================================================================
-- RNGdle Pocket hotfix 25.11.: the Gibbler gets ×1.8 HP for every time he was beaten (all weeks).
-- HP = 20,457 × 1.8^(Gibbler wins so far): 1st 20,457 · 2nd 36,823 · 3rd 66,281 · 4th 119,306 · 5th 214,750 …
-- Done by a trigger on new raids, so it works with the 1.6 and 1.7 functions alike (Bosco unchanged).
-- Also fixes the HP of this week's Gibbler that isn't beaten yet (parts being collected or already summoned).
-- No app update needed. Safe to run twice.
-- ============================================================================

create or replace function public.rng_gibbler_hp() returns int
  language sql stable security definer set search_path = public as $$
  select least(2000000000, round(20457 * power(1.8, (select count(*) from public.rng_raids where boss = 'gibbler' and won_at is not null))))::int $$;
revoke all on function public.rng_gibbler_hp() from public, anon, authenticated;

create or replace function public.rng_raids_hp() returns trigger
  language plpgsql security definer set search_path = public as $$
begin
  if new.boss = 'gibbler' then new.hp := public.rng_gibbler_hp(); end if;
  return new;
end $$;
revoke all on function public.rng_raids_hp() from public, anon, authenticated;

drop trigger if exists rng_raids_hp on public.rng_raids;
create trigger rng_raids_hp before insert on public.rng_raids for each row execute function public.rng_raids_hp();

-- This week's unbeaten Gibbler (if there is one) gets the new HP now.
update public.rng_raids set hp = greatest(dmg + 1, public.rng_gibbler_hp())
 where id = (select id from public.rng_raids where wk = public.rng_wk() order by id desc limit 1)
   and boss = 'gibbler' and won_at is null;


-- ============================================================================
-- RNGdle Pocket v1.6.1 (part 2): Raid "Gambling King Bosco"
-- Run it together with the 1.6.1 game push (APP_VERSION 1.6.1): the last line makes everyone update.
-- Includes hotfix_gibbler_hp_week.sql (no need to run that one).
-- Every week starts with the Gibbler, then Bosco, Gibbler, Bosco, ... (each next raid starts when the last one is beaten).
-- HP (Nico 26.11.): Gibbler 20,457 / Bosco 77,777, × 1.8 for every time that boss was already beaten this week:
--   Gibbler 20,457 → Bosco 77,777 → Gibbler ×1.8 → Bosco ×1.8 → Gibbler ×1.8² → ...  Everything resets Monday 0:00.
-- Not beaten by Monday 0:00 = gone, no loot. 7 Bosco treasures.
-- If a Gibbler was beaten before this runs and the old app already started collecting parts for another Gibbler,
-- that unsummoned raid becomes Bosco (its parts are dropped; the finders keep their prisms).
-- Bosco hits can be big (777 jackpot ×7, Lucky Chip ×2): a hit is clamped to ±3,000 (Gibbler ±500, was ±200).
-- Reaction "bosco" (raid loot, owned as "rx:bosco"). Party Potions stack. Safe to run twice.
-- ============================================================================

-- Boss HP: base × 1.8^(wins of that boss in week w).
create or replace function public.rng_boss_hp(b text, w date default public.rng_wk()) returns int
  language sql stable security definer set search_path = public as $$
  select least(2000000000, round((case when b = 'bosco' then 77777 else 20457 end) * power(1.8, (select count(*) from public.rng_raids
    where boss = b and won_at is not null and wk = w))))::int $$;
revoke all on function public.rng_boss_hp(text, date) from public, anon, authenticated;

create or replace function public.rng_gibbler_hp() returns int
  language sql stable security definer set search_path = public as $$ select public.rng_boss_hp('gibbler') $$;
revoke all on function public.rng_gibbler_hp() from public, anon, authenticated;

create or replace function public.rng_raids_hp() returns trigger
  language plpgsql security definer set search_path = public as $$
begin
  if new.boss in ('gibbler', 'bosco') then new.hp := public.rng_boss_hp(new.boss, new.wk); end if;
  return new;
end $$;
revoke all on function public.rng_raids_hp() from public, anon, authenticated;

drop trigger if exists rng_raids_hp on public.rng_raids;
create trigger rng_raids_hp before insert on public.rng_raids for each row execute function public.rng_raids_hp();

-- Which boss comes next this week: the newest raid's boss while it isn't beaten, else the other one. No raid yet = the Gibbler.
create or replace function public.rng_raid_next(w date) returns text
  language sql stable security definer set search_path = public as $$
  select coalesce((select case when r.won_at is null then r.boss when r.boss = 'gibbler' then 'bosco' else 'gibbler' end
                   from public.rng_raids r where r.wk = w order by r.id desc limit 1), 'gibbler') $$;
revoke all on function public.rng_raid_next(date) from public, anon, authenticated;

-- Old app started a Gibbler right after a Gibbler win → turn that unsummoned raid into Bosco.
do $$
declare
  w date := public.rng_wk();
  rid bigint := (select id from public.rng_raids where wk = w order by id desc limit 1);
  pid bigint := (select id from public.rng_raids where wk = w and id < coalesce(rid, 0) order by id desc limit 1);
begin
  if rid is not null and pid is not null
     and (select boss = 'gibbler' and spawned_at is null and won_at is null from public.rng_raids where id = rid)
     and (select boss = 'gibbler' and won_at is not null from public.rng_raids where id = pid) then
    delete from public.rng_raid_parts where raid_id = rid;
    update public.rng_raids set boss = 'bosco', hp = public.rng_boss_hp('bosco', w), dmg = 0 where id = rid;
  end if;
end $$;

-- The newest raid of this week (1.6.1 + 'next' and 'beaten_b' = Bosco wins this week).
create or replace function public.rng_raid_info(a uuid) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare rid bigint := (select id from public.rng_raids where wk = public.rng_wk() order by id desc limit 1);
begin
  if rid is null then return null; end if;
  return (select json_build_object(
    'id', r.id, 'boss', r.boss, 'hp', r.hp, 'dmg', r.dmg,
    'parts', coalesce((select json_agg(p.part order by p.at) from public.rng_raid_parts p where p.raid_id = r.id), '[]'::json),
    'found', coalesce((select json_object_agg(p.part, json_build_object('by', ac.display, 'uid', p.account_id)) from public.rng_raid_parts p
                       left join public.rng_accounts ac on ac.id = p.account_id where p.raid_id = r.id), '{}'::json),
    'fight', r.spawned_at is not null and r.won_at is null and now() < r.ends_at,
    'spawned', case when r.spawned_at is null then null else floor(extract(epoch from r.spawned_at) * 1000) end,
    'ends', case when r.ends_at is null then null else floor(extract(epoch from r.ends_at) * 1000) end,
    'won', r.won_at is not null,
    'starter', (select display from public.rng_accounts where id = r.starter),
    'beaten', (select count(*) from public.rng_raids x where x.wk = r.wk and x.won_at is not null),
    'beaten_b', (select count(*) from public.rng_raids x where x.wk = r.wk and x.won_at is not null and x.boss = 'bosco'),
    'next', public.rng_raid_next(r.wk),
    'mine', (select json_build_object('rolls', f.rolls, 'dmg', f.dmg) from public.rng_raid_fighters f where f.raid_id = r.id and f.account_id = a))
    from public.rng_raids r where r.id = rid);
end $$;
revoke all on function public.rng_raid_info(uuid) from public, anon, authenticated;

-- A part (Gibbler) or treasure (Bosco) dropped on this phone. The server starts the next raid when the last one is beaten,
-- picks one of the missing pieces (no duplicates) and summons the boss with the last one (6 Gibbler parts, 7 Bosco treasures).
create or replace function public.rng_raid_part(p_token text, p_req text) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  w date := public.rng_wk();
  rid bigint;
  bs text;
  pool text[];
  pt text;
  cnt int;
begin
  if a is null then raise exception 'signed_out'; end if;
  perform pg_advisory_xact_lock(6661);
  pt := (select part from public.rng_raid_parts where req = p_req and account_id = a limit 1);
  if pt is not null then
    return json_build_object('ok', true, 'part', pt, 'again', true, 'raid', public.rng_raid_info(a));
  end if;
  rid := (select id from public.rng_raids where wk = w order by id desc limit 1);
  if rid is null or (select won_at is not null from public.rng_raids where id = rid) then
    bs := public.rng_raid_next(w);
    insert into public.rng_raids (wk, boss, hp) values (w, bs, public.rng_boss_hp(bs, w));   -- trigger sets the same hp
    rid := (select id from public.rng_raids where wk = w order by id desc limit 1);
  end if;
  if (select spawned_at is not null from public.rng_raids where id = rid) then
    return json_build_object('ok', false, 'raid', public.rng_raid_info(a));      -- the boss is already here
  end if;
  bs := (select boss from public.rng_raids where id = rid);
  pool := case when bs = 'bosco' then array['coin', 'dice', 'ring', 'bag', 'keys', 'joker', 'ticket']
               else array['fart', 'brain', 'beans', 'poop', 'tail', 'head'] end;
  pt := (select x from unnest(pool) x where x not in (select part from public.rng_raid_parts where raid_id = rid) order by random() limit 1);
  if pt is null then return json_build_object('ok', false, 'raid', public.rng_raid_info(a)); end if;
  insert into public.rng_raid_parts (raid_id, part, account_id, req) values (rid, pt, a, p_req);
  cnt := (select count(*) from public.rng_raid_parts where raid_id = rid);
  if cnt >= array_length(pool, 1) then
    update public.rng_raids set spawned_at = now(), starter = a,
      ends_at = ((w + 7)::timestamp at time zone 'Europe/Berlin') where id = rid;
  end if;
  return json_build_object('ok', true, 'part', pt, 'boss', bs, 'summoned', cnt >= array_length(pool, 1), 'raid', public.rng_raid_info(a));
end $$;
revoke all on function public.rng_raid_part(text, text) from public;
grant execute on function public.rng_raid_part(text, text) to anon, authenticated;

-- The phone scored a raid hit: damage (negative = heal) on the boss, the roll on the boss board. Clamp per boss.
create or replace function public.rng_raid_hit(p_token text, p_raid bigint, p_n int, p_ep numeric, p_dmg int) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  lim int;
  d int;
  fin boolean := false;
begin
  if a is null then raise exception 'signed_out'; end if;
  perform 1 from public.rng_raids where id = p_raid for update;
  if not coalesce((select spawned_at is not null and won_at is null and now() < ends_at from public.rng_raids where id = p_raid), false) then
    return json_build_object('ok', false, 'raid', public.rng_raid_info(a));
  end if;
  lim := case when (select boss from public.rng_raids where id = p_raid) = 'bosco' then 3000 else 500 end;
  d := least(lim, greatest(-lim, coalesce(p_dmg, 0)));
  update public.rng_raids set dmg = greatest(0, least(hp, dmg + d)) where id = p_raid;
  if (select dmg >= hp from public.rng_raids where id = p_raid) then
    update public.rng_raids set won_at = now(), final_by = a where id = p_raid;
    fin := true;
  end if;
  insert into public.rng_raid_fighters (raid_id, account_id, rolls, dmg, best_ep, best_n, best_at)
    values (p_raid, a, 1, d, p_ep, p_n, now())
    on conflict (raid_id, account_id) do update set rolls = rng_raid_fighters.rolls + 1, dmg = rng_raid_fighters.dmg + d,
      best_ep = greatest(rng_raid_fighters.best_ep, excluded.best_ep),
      best_n = case when excluded.best_ep > rng_raid_fighters.best_ep then excluded.best_n else rng_raid_fighters.best_n end,
      best_at = case when excluded.best_ep > rng_raid_fighters.best_ep then excluded.best_at else rng_raid_fighters.best_at end;
  if (select count(*) < 25 or min(ep) < p_ep from (select ep from public.rng_raid_top where raid_id = p_raid order by ep desc limit 25) t) then
    insert into public.rng_raid_top (raid_id, account_id, n, ep) values (p_raid, a, p_n, p_ep);
    delete from public.rng_raid_top where raid_id = p_raid and id not in
      (select id from public.rng_raid_top where raid_id = p_raid order by ep desc, id limit 25);
  end if;
  return json_build_object('ok', true, 'final', fin, 'raid', public.rng_raid_info(a));
end $$;
revoke all on function public.rng_raid_hit(text, bigint, int, numeric, int) from public;
grant execute on function public.rng_raid_hit(text, bigint, int, numeric, int) to anon, authenticated;

-- Reactions: + Bosco (raid loot, needs "rx:bosco" in the save's owned list, like the Gibbler).
alter table public.rng_reacts drop constraint if exists rng_reacts_kind_check;
alter table public.rng_reacts add constraint rng_reacts_kind_check check (kind in ('jerry', 'hampter', 'bobert', 'gibbler', 'bosco'));
create or replace function public.rng_react(p_token text, p_event bigint, p_kind text default 'jerry') returns json
  language plpgsql security definer set search_path = public as $$
declare a uuid := public.rng_session(p_token); owner uuid;
begin
  if a is null then raise exception 'signed_out'; end if;
  owner := (select account_id from public.rng_events where id = p_event and at > now() - interval '10 minutes');
  if owner is null then return json_build_object('ok', false, 'error', 'old'); end if;
  if owner = a then return json_build_object('ok', false, 'error', 'own'); end if;
  if p_kind is null or p_kind not in ('jerry', 'hampter', 'bobert', 'gibbler', 'bosco') then return json_build_object('ok', false, 'error', 'kind'); end if;
  if p_kind in ('gibbler', 'bosco') and not coalesce((select (data -> 'owned') ? ('rx:' || p_kind) from public.rng_saves where account_id = a), false) then
    return json_build_object('ok', false, 'error', 'kind');
  end if;
  insert into public.rng_reacts (event_id, from_id, kind) values (p_event, a, p_kind) on conflict (event_id, from_id) do nothing;
  return json_build_object('ok', true);
end $$;
revoke all on function public.rng_react(text, bigint, text) from public;
grant execute on function public.rng_react(text, bigint, text) to anon, authenticated;

-- Party Potions stack (Nico 25.11.): a potion during a running party adds its time (2 min + 1 min per other player online)
-- instead of failing with party_running. One update on the rng_meta row, so two potions at the same moment both count.
-- party_by / party_req = the last player who used one (lost-answer retries and 'preq' keep working for them).
create or replace function public.rng_party_start(p_token text, p_req text default null) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare a uuid := public.rng_session(p_token); others int; dur interval;
begin
  if a is null then raise exception 'signed_out'; end if;
  if p_req is not null and exists (select 1 from public.rng_meta where id and party_req = p_req and party_by = a) then
    return public.rng_pulse(p_token, true);                         -- asked again after a lost answer: it's already counted
  end if;
  update public.rng_accounts set last_seen = now() where id = a;
  others := (select count(*) from public.rng_accounts where last_seen > now() - interval '100 seconds' and id <> a);
  dur := interval '2 minutes' + others * interval '1 minute';
  update public.rng_meta
     set party_ids = case when party_until > now()
                          then array(select distinct x from unnest(party_ids || array(select id from public.rng_accounts where last_seen > now() - interval '100 seconds')) x)
                          else array(select id from public.rng_accounts where last_seen > now() - interval '100 seconds') end,
         party_until = case when party_until > now() then party_until + dur else now() + dur end,
         party_by = a, party_req = p_req
   where id;
  return public.rng_pulse(p_token, true);
end $$;
revoke all on function public.rng_party_start(text, text) from public;
grant execute on function public.rng_party_start(text, text) to anon, authenticated;

-- This release needs everyone on v1.6.1 or newer.
update public.rng_meta set min_ver = greatest(min_ver, 10601) where id;
notify pgrst, 'reload schema';

select id, wk, boss, hp, dmg, spawned_at is not null as summoned, won_at is not null as won from public.rng_raids where wk = public.rng_wk() order by id;

-- ============================================================================
-- RNGdle Pocket v1.6.2: Raid "Small Enemy Spider" (boss 3 of 5)
-- Run it together with the 1.6.2 game push (APP_VERSION 1.6.2): the last line makes everyone update.
-- Order every week: Gibbler → Bosco → Small Enemy Spider → Gibbler ×1.8 → Bosco ×1.8 → Spider ×1.8 → …
--   (each next raid starts when the last one is beaten; everything resets Monday 0:00).
-- HP (Nico 30.11.): Small Enemy Spider 198,500 × 1.8 for every time it was already beaten this week. 8 robot parts summon it.
-- At 20 % HP it turns into the Giant Enemy Spider: giant_at is set once by the hit that gets it there and never undone
--   (a heal back above 20 % doesn't shrink it again).
-- Armor (Small 8 / Giant 24) is taken off by the phone, like Bosco's 7s; the server clamps a spider hit to ±1,000.
-- If Bosco was already beaten this week and the 1.6.1 app started collecting parts for the next Gibbler, that unsummoned
--   raid becomes the spider (its parts are dropped; the finders keep their prisms), like the 1.6.1 Bosco switch.
-- Reaction "spider" (raid loot, owned as "rx:spider").
-- Nico 29.11.: Overclock II (shop.oc2, another −1 s on normal rolls; Nico 30.11.: Overclock I + II no longer work on raid rolls) and Armor Breaker (upgrade: the armor of the current raid
--   is down by p % for t seconds for everyone; rng_raid_break, raid info brk + brk_ms). Safe to run twice.
-- ============================================================================

alter table public.rng_raids add column if not exists giant_at timestamptz;
alter table public.rng_raids add column if not exists brk_pct int not null default 0;
alter table public.rng_raids add column if not exists brk_until timestamptz;

-- Boss HP: base × 1.8^(wins of that boss in week w).
create or replace function public.rng_boss_hp(b text, w date default public.rng_wk()) returns int
  language sql stable security definer set search_path = public as $$
  select least(2000000000, round((case b when 'bosco' then 77777 when 'spider' then 198500 else 20457 end) * power(1.8, (select count(*) from public.rng_raids
    where boss = b and won_at is not null and wk = w))))::int $$;
revoke all on function public.rng_boss_hp(text, date) from public, anon, authenticated;

create or replace function public.rng_raids_hp() returns trigger
  language plpgsql security definer set search_path = public as $$
begin
  if new.boss in ('gibbler', 'bosco', 'spider') then new.hp := public.rng_boss_hp(new.boss, new.wk); end if;
  return new;
end $$;
revoke all on function public.rng_raids_hp() from public, anon, authenticated;

drop trigger if exists rng_raids_hp on public.rng_raids;
create trigger rng_raids_hp before insert on public.rng_raids for each row execute function public.rng_raids_hp();

-- Which boss comes next this week: the newest raid's boss while it isn't beaten, else the next one in the circle
-- Gibbler → Bosco → Spider → Gibbler. No raid yet = the Gibbler.
create or replace function public.rng_raid_next(w date) returns text
  language sql stable security definer set search_path = public as $$
  select coalesce((select case when r.won_at is null then r.boss when r.boss = 'gibbler' then 'bosco' when r.boss = 'bosco' then 'spider' else 'gibbler' end
                   from public.rng_raids r where r.wk = w order by r.id desc limit 1), 'gibbler') $$;
revoke all on function public.rng_raid_next(date) from public, anon, authenticated;

-- 1.6.1 app started a Gibbler right after a Bosco win → that unsummoned raid becomes the spider.
do $$
declare
  w date := public.rng_wk();
  rid bigint := (select id from public.rng_raids where wk = w order by id desc limit 1);
  pid bigint := (select id from public.rng_raids where wk = w and id < coalesce(rid, 0) order by id desc limit 1);
begin
  if rid is not null and pid is not null
     and (select boss = 'gibbler' and spawned_at is null and won_at is null from public.rng_raids where id = rid)
     and (select boss = 'bosco' and won_at is not null from public.rng_raids where id = pid) then
    delete from public.rng_raid_parts where raid_id = rid;
    update public.rng_raids set boss = 'spider', hp = public.rng_boss_hp('spider', w), dmg = 0 where id = rid;
  end if;
end $$;

-- The newest raid of this week (1.6.2 + 'giant' = the spider turned giant, 'beaten_s' = spider wins this week).
create or replace function public.rng_raid_info(a uuid) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare rid bigint := (select id from public.rng_raids where wk = public.rng_wk() order by id desc limit 1);
begin
  if rid is null then return null; end if;
  return (select json_build_object(
    'id', r.id, 'boss', r.boss, 'hp', r.hp, 'dmg', r.dmg,
    'parts', coalesce((select json_agg(p.part order by p.at) from public.rng_raid_parts p where p.raid_id = r.id), '[]'::json),
    'found', coalesce((select json_object_agg(p.part, json_build_object('by', ac.display, 'uid', p.account_id)) from public.rng_raid_parts p
                       left join public.rng_accounts ac on ac.id = p.account_id where p.raid_id = r.id), '{}'::json),
    'fight', r.spawned_at is not null and r.won_at is null and now() < r.ends_at,
    'spawned', case when r.spawned_at is null then null else floor(extract(epoch from r.spawned_at) * 1000) end,
    'ends', case when r.ends_at is null then null else floor(extract(epoch from r.ends_at) * 1000) end,
    'won', r.won_at is not null,
    'giant', r.giant_at is not null,
    'brk', case when r.brk_until > now() then r.brk_pct else 0 end,
    'brk_ms', case when r.brk_until > now() then ceil(extract(epoch from r.brk_until - now()) * 1000) else 0 end,
    'starter', (select display from public.rng_accounts where id = r.starter),
    'beaten', (select count(*) from public.rng_raids x where x.wk = r.wk and x.won_at is not null),
    'beaten_b', (select count(*) from public.rng_raids x where x.wk = r.wk and x.won_at is not null and x.boss = 'bosco'),
    'beaten_s', (select count(*) from public.rng_raids x where x.wk = r.wk and x.won_at is not null and x.boss = 'spider'),
    'next', public.rng_raid_next(r.wk),
    'mine', (select json_build_object('rolls', f.rolls, 'dmg', f.dmg) from public.rng_raid_fighters f where f.raid_id = r.id and f.account_id = a))
    from public.rng_raids r where r.id = rid);
end $$;
revoke all on function public.rng_raid_info(uuid) from public, anon, authenticated;

-- A part (Gibbler), treasure (Bosco) or robot part (spider) dropped on this phone. The server starts the next raid when the last one
-- is beaten, picks one of the missing pieces (no duplicates) and summons the boss with the last one (6 / 7 / 8 pieces).
create or replace function public.rng_raid_part(p_token text, p_req text) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  w date := public.rng_wk();
  rid bigint;
  bs text;
  pool text[];
  pt text;
  cnt int;
begin
  if a is null then raise exception 'signed_out'; end if;
  perform pg_advisory_xact_lock(6661);
  pt := (select part from public.rng_raid_parts where req = p_req and account_id = a limit 1);
  if pt is not null then
    return json_build_object('ok', true, 'part', pt, 'again', true, 'raid', public.rng_raid_info(a));
  end if;
  rid := (select id from public.rng_raids where wk = w order by id desc limit 1);
  if rid is null or (select won_at is not null from public.rng_raids where id = rid) then
    bs := public.rng_raid_next(w);
    insert into public.rng_raids (wk, boss, hp) values (w, bs, public.rng_boss_hp(bs, w));   -- trigger sets the same hp
    rid := (select id from public.rng_raids where wk = w order by id desc limit 1);
  end if;
  if (select spawned_at is not null from public.rng_raids where id = rid) then
    return json_build_object('ok', false, 'raid', public.rng_raid_info(a));      -- the boss is already here
  end if;
  bs := (select boss from public.rng_raids where id = rid);
  pool := case bs when 'bosco' then array['coin', 'dice', 'ring', 'bag', 'keys', 'joker', 'ticket']
                  when 'spider' then array['leg', 'bolt', 'gear', 'battery', 'disk', 'cord', 'eye', 'tape']
                  else array['fart', 'brain', 'beans', 'poop', 'tail', 'head'] end;
  pt := (select x from unnest(pool) x where x not in (select part from public.rng_raid_parts where raid_id = rid) order by random() limit 1);
  if pt is null then return json_build_object('ok', false, 'raid', public.rng_raid_info(a)); end if;
  insert into public.rng_raid_parts (raid_id, part, account_id, req) values (rid, pt, a, p_req);
  cnt := (select count(*) from public.rng_raid_parts where raid_id = rid);
  if cnt >= array_length(pool, 1) then
    update public.rng_raids set spawned_at = now(), starter = a,
      ends_at = ((w + 7)::timestamp at time zone 'Europe/Berlin') where id = rid;
  end if;
  return json_build_object('ok', true, 'part', pt, 'boss', bs, 'summoned', cnt >= array_length(pool, 1), 'raid', public.rng_raid_info(a));
end $$;
revoke all on function public.rng_raid_part(text, text) from public;
grant execute on function public.rng_raid_part(text, text) to anon, authenticated;

-- The phone scored a raid hit: damage (negative = heal) on the boss, the roll on the boss board. Clamp per boss
-- (Gibbler ±500, Bosco ±3,000, spider ±1,000). The spider turns giant once it is down to 20 % HP.
create or replace function public.rng_raid_hit(p_token text, p_raid bigint, p_n int, p_ep numeric, p_dmg int) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  bs text;
  lim int;
  d int;
  fin boolean := false;
begin
  if a is null then raise exception 'signed_out'; end if;
  perform 1 from public.rng_raids where id = p_raid for update;
  if not coalesce((select spawned_at is not null and won_at is null and now() < ends_at from public.rng_raids where id = p_raid), false) then
    return json_build_object('ok', false, 'raid', public.rng_raid_info(a));
  end if;
  bs := (select boss from public.rng_raids where id = p_raid);
  lim := case bs when 'bosco' then 3000 when 'spider' then 1000 else 500 end;
  d := least(lim, greatest(-lim, coalesce(p_dmg, 0)));
  update public.rng_raids set dmg = greatest(0, least(hp, dmg + d)) where id = p_raid;
  if bs = 'spider' then
    update public.rng_raids set giant_at = now() where id = p_raid and giant_at is null and dmg * 5 >= hp * 4;   -- ≤ 20 % HP left
  end if;
  if (select dmg >= hp from public.rng_raids where id = p_raid) then
    update public.rng_raids set won_at = now(), final_by = a where id = p_raid;
    fin := true;
  end if;
  insert into public.rng_raid_fighters (raid_id, account_id, rolls, dmg, best_ep, best_n, best_at)
    values (p_raid, a, 1, d, p_ep, p_n, now())
    on conflict (raid_id, account_id) do update set rolls = rng_raid_fighters.rolls + 1, dmg = rng_raid_fighters.dmg + d,
      best_ep = greatest(rng_raid_fighters.best_ep, excluded.best_ep),
      best_n = case when excluded.best_ep > rng_raid_fighters.best_ep then excluded.best_n else rng_raid_fighters.best_n end,
      best_at = case when excluded.best_ep > rng_raid_fighters.best_ep then excluded.best_at else rng_raid_fighters.best_at end;
  if (select count(*) < 25 or min(ep) < p_ep from (select ep from public.rng_raid_top where raid_id = p_raid order by ep desc limit 25) t) then
    insert into public.rng_raid_top (raid_id, account_id, n, ep) values (p_raid, a, p_n, p_ep);
    delete from public.rng_raid_top where raid_id = p_raid and id not in
      (select id from public.rng_raid_top where raid_id = p_raid order by ep desc, id limit 25);
  end if;
  return json_build_object('ok', true, 'final', fin, 'raid', public.rng_raid_info(a));
end $$;
revoke all on function public.rng_raid_hit(text, bigint, int, numeric, int) from public;
grant execute on function public.rng_raid_hit(text, bigint, int, numeric, int) to anon, authenticated;

-- Reactions: + Spider (raid loot, needs "rx:spider" in the save's owned list, like the Gibbler and Bosco).
alter table public.rng_reacts drop constraint if exists rng_reacts_kind_check;
alter table public.rng_reacts add constraint rng_reacts_kind_check check (kind in ('jerry', 'hampter', 'bobert', 'gibbler', 'bosco', 'spider'));
create or replace function public.rng_react(p_token text, p_event bigint, p_kind text default 'jerry') returns json
  language plpgsql security definer set search_path = public as $$
declare a uuid := public.rng_session(p_token); owner uuid;
begin
  if a is null then raise exception 'signed_out'; end if;
  owner := (select account_id from public.rng_events where id = p_event and at > now() - interval '10 minutes');
  if owner is null then return json_build_object('ok', false, 'error', 'old'); end if;
  if owner = a then return json_build_object('ok', false, 'error', 'own'); end if;
  if p_kind is null or p_kind not in ('jerry', 'hampter', 'bobert', 'gibbler', 'bosco', 'spider') then return json_build_object('ok', false, 'error', 'kind'); end if;
  if p_kind in ('gibbler', 'bosco', 'spider') and not coalesce((select (data -> 'owned') ? ('rx:' || p_kind) from public.rng_saves where account_id = a), false) then
    return json_build_object('ok', false, 'error', 'kind');
  end if;
  insert into public.rng_reacts (event_id, from_id, kind) values (p_event, a, p_kind) on conflict (event_id, from_id) do nothing;
  return json_build_object('ok', true);
end $$;
revoke all on function public.rng_react(text, bigint, text) from public;
grant execute on function public.rng_react(text, bigint, text) to anon, authenticated;

-- Armor Breaker (1.6.2 upgrade): an attack broke the armor of the current raid: p % less armor for t s, for everyone.
-- A stronger break that is still on stays; the same or a weaker one starts over. Clamped to 30 % / 60 s.
create or replace function public.rng_raid_break(p_token text, p_raid bigint, p_pct int, p_secs int) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  p int := least(30, greatest(1, coalesce(p_pct, 0)));
  t int := least(60, greatest(1, coalesce(p_secs, 0)));
begin
  if a is null then raise exception 'signed_out'; end if;
  perform 1 from public.rng_raids where id = p_raid for update;
  if not coalesce((select spawned_at is not null and won_at is null and now() < ends_at from public.rng_raids where id = p_raid), false) then
    return json_build_object('ok', false, 'raid', public.rng_raid_info(a));
  end if;
  update public.rng_raids set brk_pct = p, brk_until = now() + make_interval(secs => t)
    where id = p_raid and not coalesce(brk_until > now() and brk_pct > p, false);
  return json_build_object('ok', true, 'raid', public.rng_raid_info(a));
end $$;
revoke all on function public.rng_raid_break(text, bigint, int, int) from public;
grant execute on function public.rng_raid_break(text, bigint, int, int) to anon, authenticated;

-- Overclock II (1.6.2): shop.oc2 = another −1 s on normal rolls (rng_roll). Nico 30.11.: Overclock I + II don't count on raid rolls (rng_raid_roll). Otherwise the 1.6.1 functions.
create or replace function public.rng_roll(p_token text, p_ver int default null, p_rev int default null) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  sv jsonb;
  xp numeric;
  pr int;
  lv int;
  ms int;
  cd interval;
  nxt timestamptz;
  rigged int;
  pi json;
begin
  if a is null then raise exception 'signed_out'; end if;
  if p_ver < (select min_ver from public.rng_meta) then raise exception 'update_required'; end if;
  sv := (select data from public.rng_saves where account_id = a);
  if p_rev < coalesce((sv ->> 'rev')::int, 0) then
    return json_build_object('ok', false, 'stale', true);                       -- another copy saved since: load that first (no cooldown used)
  end if;
  pi := public.rng_party_info(a);
  nxt := (select next_roll_at from public.rng_accounts where id = a);
  if nxt > now() then
    return json_build_object('ok', false, 'wait_ms', greatest(0, ceil(extract(epoch from nxt - now()) * 1000)), 'party', pi -> 'party', 'joined', pi -> 'joined');
  end if;
  xp := case when jsonb_typeof(sv -> 'xp') = 'number' then (sv ->> 'xp')::numeric else 0 end;
  pr := case when jsonb_typeof(sv -> 'pres') = 'number' then least(10, greatest(0, floor((sv ->> 'pres')::numeric)::int)) else 0 end;
  lv := (select count(*) from unnest(array[22100000, 118000000, 312000000, 333000000, 356000000, 380000000, 406000000, 433000000,
                                           463000000, 495000000, 529000000, 565000000, 604000000]) t where xp >= t);
  lv := (array[1, 50, 75, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100])[lv + 1];    -- only the levels that change the speed
  lv := least(lv, 90 + pr);                                                         -- level cap
  if pr > 0 then lv := greatest(lv, 89 + pr); end if;                              -- highest level ever reached
  ms := case when lv >= 100 then 6250 when lv >= 90 then 8250 - 100 * (lv - 89) when lv >= 75 then 8250 when lv >= 50 then 9000 else 10000 end;
  if (sv -> 'shop' ->> 'oc') = '1' then ms := ms - 1000; end if;                       -- Overclock (shop)
  if (sv -> 'shop' ->> 'oc2') = '1' then ms := ms - 1000; end if;                      -- Overclock II (shop, 1.6.2)
  cd := make_interval(secs => ms / 1000.0);
  if coalesce((select party_until > now() from public.rng_meta), false) then cd := cd / 2; end if;   -- Party Potion (shop)
  update public.rng_accounts set next_roll_at = now() + cd where id = a and next_roll_at <= now();
  if not found then                                              -- another roll got there first
    nxt := (select next_roll_at from public.rng_accounts where id = a);
    return json_build_object('ok', false, 'wait_ms', greatest(0, ceil(extract(epoch from nxt - now()) * 1000)), 'party', pi -> 'party', 'joined', pi -> 'joined');
  end if;
  rigged := (select number from public.rng_pranks where account_id = a and remaining > 0);
  if rigged is not null then                                     -- owner prank: fixed number, doesn't count
    update public.rng_pranks set remaining = remaining - 1 where account_id = a;
    return json_build_object('ok', true, 'number', rigged, 'free', true, 'wait_ms', ceil(extract(epoch from cd) * 1000), 'party', pi -> 'party', 'joined', pi -> 'joined');
  end if;
  return json_build_object('ok', true, 'number', floor(random() * 1000001)::int, 'wait_ms', ceil(extract(epoch from cd) * 1000), 'party', pi -> 'party', 'joined', pi -> 'joined');
end $$;
revoke all on function public.rng_roll(text, int, int) from public;
grant execute on function public.rng_roll(text, int, int) to anon, authenticated;

create or replace function public.rng_raid_roll(p_token text, p_ver int default null, p_rev int default null) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  sv jsonb;
  fr int; mr int;
  cd numeric;
  nxt timestamptz;
  k int;
  u numeric;
  pi json;
begin
  if a is null then raise exception 'signed_out'; end if;
  if p_ver < (select min_ver from public.rng_meta) then raise exception 'update_required'; end if;
  sv := (select data from public.rng_saves where account_id = a);
  if p_rev < coalesce((sv ->> 'rev')::int, 0) then return json_build_object('ok', false, 'stale', true); end if;
  if not coalesce((select r.spawned_at is not null and r.won_at is null and now() < r.ends_at
                   from public.rng_raids r where r.wk = public.rng_wk() order by r.id desc limit 1), false) then
    return json_build_object('ok', false, 'over', true, 'raid', public.rng_raid_info(a));
  end if;
  pi := public.rng_party_info(a);
  nxt := (select next_raid_at from public.rng_accounts where id = a);
  if nxt > now() then
    return json_build_object('ok', false, 'wait_ms', greatest(0, ceil(extract(epoch from nxt - now()) * 1000)), 'party', pi -> 'party', 'joined', pi -> 'joined');
  end if;
  fr := least(10, greatest(0, coalesce((sv -> 'up' ->> 'fr')::int, 0)));
  mr := least(10, greatest(0, coalesce((sv -> 'up' ->> 'mr')::int, 0)));
  cd := 10 - (array[0, 1, 1.5, 2, 2.5, 3.5, 4, 4.5, 5, 6, 7.5])[fr + 1];           -- Faster Rolls I–X
  -- Overclock I + II: normal rolls only (Nico 30.11.)
  if coalesce((select party_until > now() from public.rng_meta), false) then cd := cd / 2; end if;   -- Party Potion
  update public.rng_accounts set next_raid_at = now() + make_interval(secs => cd) where id = a and next_raid_at <= now();
  if not found then
    nxt := (select next_raid_at from public.rng_accounts where id = a);
    return json_build_object('ok', false, 'wait_ms', greatest(0, ceil(extract(epoch from nxt - now()) * 1000)), 'party', pi -> 'party', 'joined', pi -> 'joined');
  end if;
  -- More Rolls I–X: 25/50/75 % Double · Double · 25/50/75 % Triple · Triple · 50 % Quadruple · 4 rolls
  u := random();
  k := case mr when 0 then 1 when 1 then 1 + (u < 0.25)::int when 2 then 1 + (u < 0.5)::int when 3 then 1 + (u < 0.75)::int
               when 4 then 2 when 5 then 2 + (u < 0.25)::int when 6 then 2 + (u < 0.5)::int when 7 then 2 + (u < 0.75)::int
               when 8 then 3 when 9 then 3 + (u < 0.5)::int else 4 end;
  return json_build_object('ok', true,
    'numbers', (select json_agg(floor(random() * 1000001)::int) from generate_series(1, k)),
    'wait_ms', ceil(cd * 1000), 'party', pi -> 'party', 'joined', pi -> 'joined');
end $$;
revoke all on function public.rng_raid_roll(text, int, int) from public;
grant execute on function public.rng_raid_roll(text, int, int) to anon, authenticated;

-- This release needs everyone on v1.6.2 or newer.
update public.rng_meta set min_ver = greatest(min_ver, 10602) where id;
notify pgrst, 'reload schema';

select id, wk, boss, hp, dmg, spawned_at is not null as summoned, giant_at is not null as giant, won_at is not null as won from public.rng_raids where wk = public.rng_wk() order by id;

-- RNGdle Pocket 1.6.2: the "ded" reaction (Nico 30.11.; free like Jerry / Hampter / Bobert). Run AFTER release_v1.6.2_spider.sql. Safe to run twice.
alter table public.rng_reacts drop constraint if exists rng_reacts_kind_check;
alter table public.rng_reacts add constraint rng_reacts_kind_check check (kind in ('jerry', 'hampter', 'bobert', 'gibbler', 'bosco', 'spider', 'ded'));
create or replace function public.rng_react(p_token text, p_event bigint, p_kind text default 'jerry') returns json
  language plpgsql security definer set search_path = public as $$
declare a uuid := public.rng_session(p_token); owner uuid;
begin
  if a is null then raise exception 'signed_out'; end if;
  owner := (select account_id from public.rng_events where id = p_event and at > now() - interval '10 minutes');
  if owner is null then return json_build_object('ok', false, 'error', 'old'); end if;
  if owner = a then return json_build_object('ok', false, 'error', 'own'); end if;
  if p_kind is null or p_kind not in ('jerry', 'hampter', 'bobert', 'gibbler', 'bosco', 'spider', 'ded') then return json_build_object('ok', false, 'error', 'kind'); end if;
  if p_kind in ('gibbler', 'bosco', 'spider') and not coalesce((select (data -> 'owned') ? ('rx:' || p_kind) from public.rng_saves where account_id = a), false) then
    return json_build_object('ok', false, 'error', 'kind');
  end if;
  insert into public.rng_reacts (event_id, from_id, kind) values (p_event, a, p_kind) on conflict (event_id, from_id) do nothing;
  return json_build_object('ok', true);
end $$;
revoke all on function public.rng_react(text, bigint, text) from public;
grant execute on function public.rng_react(text, bigint, text) to anon, authenticated;

-- ============================================================================
-- RNGdle Pocket: roll log for spotting autoclickers (Nico 30.11.2026). SQL only, no game update needed; works with 1.6.1 and 1.6.2.
-- Every time the server starts a cooldown (a normal roll in rng_roll or an attack in rng_raid_roll), a trigger on rng_accounts
-- writes one row: who, when, and when the next roll is allowed. Autoroller rolls don't count (they don't use the cooldown).
-- Kept 14 days. Nobody can read it from the app (RLS on, no policies); only you in the SQL Editor.
-- Safe to run twice. To remove it again: drop trigger rng_roll_log on public.rng_accounts; drop table public.rng_roll_log;
-- ============================================================================

create table if not exists public.rng_roll_log (
  id bigserial primary key,
  account_id uuid not null references public.rng_accounts(id) on delete cascade,
  at timestamptz not null default now(),
  raid boolean not null default false,
  next_at timestamptz not null                      -- when the button was ready again
);
create index if not exists rng_roll_log_acc on public.rng_roll_log (account_id, raid, at);
create index if not exists rng_roll_log_at on public.rng_roll_log (at);
alter table public.rng_roll_log enable row level security;
revoke all on public.rng_roll_log from public, anon, authenticated;
revoke all on sequence public.rng_roll_log_id_seq from public, anon, authenticated;

create or replace function public.rng_roll_log_trg() returns trigger
  language plpgsql security definer set search_path = public as $$
begin
  if new.next_roll_at is distinct from old.next_roll_at and new.next_roll_at > now() then
    insert into public.rng_roll_log (account_id, raid, next_at) values (new.id, false, new.next_roll_at);
  end if;
  if new.next_raid_at is distinct from old.next_raid_at and new.next_raid_at > now() then
    insert into public.rng_roll_log (account_id, raid, next_at) values (new.id, true, new.next_raid_at);
  end if;
  if random() < 0.002 then delete from public.rng_roll_log where at < now() - interval '14 days'; end if;   -- tidy up now and then
  return new;
end $$;
revoke all on function public.rng_roll_log_trg() from public, anon, authenticated;

drop trigger if exists rng_roll_log on public.rng_accounts;
create trigger rng_roll_log after update of next_roll_at, next_raid_at on public.rng_accounts
  for each row execute function public.rng_roll_log_trg();

notify pgrst, 'reload schema';
select 'roll log on' as status;

-- ============================================================================
-- RNGdle Pocket v1.7.0: Raid "The Bling Brothers" (boss 4 of 5) + 3 reactions
-- Run it together with the 1.7.0 game push (APP_VERSION 1.7.0): the last line makes everyone update.
-- Order every week: Gibbler → Bosco → Small Enemy Spider → Bling Brothers → Gibbler ×1.8 → Bosco ×1.8 → …
--   (each next raid starts when the last one is beaten; everything resets Monday 0:00).
-- HP (Nico's roadmap): 365,247 × 1.8 for every time they were already beaten this week. 9 pieces of bling summon them.
-- Three brothers, each with a third of the HP (bro = damage per brother; hp / 3 each, the first hp % 3 of them get 1 more).
--   The phone says which one it hit (p_bro = the one standing in front when the attack was rolled; every phone works that out the same way
--   from the raid id and the time). The server only checks that he is still standing, else the hit goes to the first one standing.
--   A heal (Trash) only heals the one hit, who is standing, so a knocked-out brother never comes back. 'ko' = this hit knocked him out.
-- Armor (9 per brother standing) and the brothers' tricks are worked out by the phone, like the spider's armor; the server clamps a hit to ±1,000.
-- If the spider was already beaten this week and the 1.6.2 app started collecting parts for the next Gibbler, that unsummoned raid becomes the
--   Bling Brothers (its parts are dropped; the finders keep their prisms), like the 1.6.2 spider switch.
-- Reactions "shizzle", "bling", "booyah" (raid loot, owned as "rx:shizzle" / "rx:bling" / "rx:booyah"). Safe to run twice.
-- ============================================================================

alter table public.rng_raids add column if not exists bro int[];

-- Boss HP: base × 1.8^(wins of that boss in week w).
create or replace function public.rng_boss_hp(b text, w date default public.rng_wk()) returns int
  language sql stable security definer set search_path = public as $$
  select least(2000000000, round((case b when 'bosco' then 77777 when 'spider' then 198500 when 'bling' then 365247 else 20457 end) * power(1.8, (select count(*) from public.rng_raids
    where boss = b and won_at is not null and wk = w))))::int $$;
revoke all on function public.rng_boss_hp(text, date) from public, anon, authenticated;

create or replace function public.rng_raids_hp() returns trigger
  language plpgsql security definer set search_path = public as $$
begin
  if new.boss in ('gibbler', 'bosco', 'spider', 'bling') then new.hp := public.rng_boss_hp(new.boss, new.wk); end if;
  if new.boss = 'bling' and new.bro is null then new.bro := array[0, 0, 0]; end if;
  return new;
end $$;
revoke all on function public.rng_raids_hp() from public, anon, authenticated;

drop trigger if exists rng_raids_hp on public.rng_raids;
create trigger rng_raids_hp before insert on public.rng_raids for each row execute function public.rng_raids_hp();

-- Which boss comes next this week: the newest raid's boss while it isn't beaten, else the next one in the circle
-- Gibbler → Bosco → Spider → Bling Brothers → Gibbler. No raid yet = the Gibbler.
create or replace function public.rng_raid_next(w date) returns text
  language sql stable security definer set search_path = public as $$
  select coalesce((select case when r.won_at is null then r.boss when r.boss = 'gibbler' then 'bosco' when r.boss = 'bosco' then 'spider'
                               when r.boss = 'spider' then 'bling' else 'gibbler' end
                   from public.rng_raids r where r.wk = w order by r.id desc limit 1), 'gibbler') $$;
revoke all on function public.rng_raid_next(date) from public, anon, authenticated;

-- 1.6.2 app started a Gibbler right after a spider win → that unsummoned raid becomes the Bling Brothers.
do $$
declare
  w date := public.rng_wk();
  rid bigint := (select id from public.rng_raids where wk = w order by id desc limit 1);
  pid bigint := (select id from public.rng_raids where wk = w and id < coalesce(rid, 0) order by id desc limit 1);
begin
  if rid is not null and pid is not null
     and (select boss = 'gibbler' and spawned_at is null and won_at is null from public.rng_raids where id = rid)
     and (select boss = 'spider' and won_at is not null from public.rng_raids where id = pid) then
    delete from public.rng_raid_parts where raid_id = rid;
    update public.rng_raids set boss = 'bling', hp = public.rng_boss_hp('bling', w), dmg = 0, bro = array[0, 0, 0] where id = rid;
  end if;
end $$;

-- The newest raid of this week (1.7 + 'bro' = damage per Bling Brother, 'beaten_l' = Bling Brothers wins this week).
create or replace function public.rng_raid_info(a uuid) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare rid bigint := (select id from public.rng_raids where wk = public.rng_wk() order by id desc limit 1);
begin
  if rid is null then return null; end if;
  return (select json_build_object(
    'id', r.id, 'boss', r.boss, 'hp', r.hp, 'dmg', r.dmg,
    'parts', coalesce((select json_agg(p.part order by p.at) from public.rng_raid_parts p where p.raid_id = r.id), '[]'::json),
    'found', coalesce((select json_object_agg(p.part, json_build_object('by', ac.display, 'uid', p.account_id)) from public.rng_raid_parts p
                       left join public.rng_accounts ac on ac.id = p.account_id where p.raid_id = r.id), '{}'::json),
    'fight', r.spawned_at is not null and r.won_at is null and now() < r.ends_at,
    'spawned', case when r.spawned_at is null then null else floor(extract(epoch from r.spawned_at) * 1000) end,
    'ends', case when r.ends_at is null then null else floor(extract(epoch from r.ends_at) * 1000) end,
    'won', r.won_at is not null,
    'giant', r.giant_at is not null,
    'bro', case when r.boss = 'bling' then to_json(coalesce(r.bro, array[0, 0, 0])) else null end,
    'brk', case when r.brk_until > now() then r.brk_pct else 0 end,
    'brk_ms', case when r.brk_until > now() then ceil(extract(epoch from r.brk_until - now()) * 1000) else 0 end,
    'starter', (select display from public.rng_accounts where id = r.starter),
    'beaten', (select count(*) from public.rng_raids x where x.wk = r.wk and x.won_at is not null),
    'beaten_b', (select count(*) from public.rng_raids x where x.wk = r.wk and x.won_at is not null and x.boss = 'bosco'),
    'beaten_s', (select count(*) from public.rng_raids x where x.wk = r.wk and x.won_at is not null and x.boss = 'spider'),
    'beaten_l', (select count(*) from public.rng_raids x where x.wk = r.wk and x.won_at is not null and x.boss = 'bling'),
    'next', public.rng_raid_next(r.wk),
    'mine', (select json_build_object('rolls', f.rolls, 'dmg', f.dmg) from public.rng_raid_fighters f where f.raid_id = r.id and f.account_id = a))
    from public.rng_raids r where r.id = rid);
end $$;
revoke all on function public.rng_raid_info(uuid) from public, anon, authenticated;

-- A part (Gibbler), treasure (Bosco), robot part (spider) or piece of bling (Bling Brothers) dropped on this phone. The server starts the next
-- raid when the last one is beaten, picks one of the missing pieces (no duplicates) and summons the boss with the last one (6 / 7 / 8 / 9 pieces).
create or replace function public.rng_raid_part(p_token text, p_req text) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  w date := public.rng_wk();
  rid bigint;
  bs text;
  pool text[];
  pt text;
  cnt int;
begin
  if a is null then raise exception 'signed_out'; end if;
  perform pg_advisory_xact_lock(6661);
  pt := (select part from public.rng_raid_parts where req = p_req and account_id = a limit 1);
  if pt is not null then
    return json_build_object('ok', true, 'part', pt, 'again', true, 'raid', public.rng_raid_info(a));
  end if;
  rid := (select id from public.rng_raids where wk = w order by id desc limit 1);
  if rid is null or (select won_at is not null from public.rng_raids where id = rid) then
    bs := public.rng_raid_next(w);
    insert into public.rng_raids (wk, boss, hp) values (w, bs, public.rng_boss_hp(bs, w));   -- trigger sets the same hp (+ bro for the brothers)
    rid := (select id from public.rng_raids where wk = w order by id desc limit 1);
  end if;
  if (select spawned_at is not null from public.rng_raids where id = rid) then
    return json_build_object('ok', false, 'raid', public.rng_raid_info(a));      -- the boss is already here
  end if;
  bs := (select boss from public.rng_raids where id = rid);
  pool := case bs when 'bosco' then array['coin', 'dice', 'ring', 'bag', 'keys', 'joker', 'ticket']
                  when 'spider' then array['leg', 'bolt', 'gear', 'battery', 'disk', 'cord', 'eye', 'tape']
                  when 'bling' then array['chain', 'grill', 'shades', 'kicks', 'mic', 'boombox', 'diamond', 'watch', 'sign']
                  else array['fart', 'brain', 'beans', 'poop', 'tail', 'head'] end;
  pt := (select x from unnest(pool) x where x not in (select part from public.rng_raid_parts where raid_id = rid) order by random() limit 1);
  if pt is null then return json_build_object('ok', false, 'raid', public.rng_raid_info(a)); end if;
  insert into public.rng_raid_parts (raid_id, part, account_id, req) values (rid, pt, a, p_req);
  cnt := (select count(*) from public.rng_raid_parts where raid_id = rid);
  if cnt >= array_length(pool, 1) then
    update public.rng_raids set spawned_at = now(), starter = a,
      ends_at = ((w + 7)::timestamp at time zone 'Europe/Berlin') where id = rid;
  end if;
  return json_build_object('ok', true, 'part', pt, 'boss', bs, 'summoned', cnt >= array_length(pool, 1), 'raid', public.rng_raid_info(a));
end $$;
revoke all on function public.rng_raid_part(text, text) from public;
grant execute on function public.rng_raid_part(text, text) to anon, authenticated;

-- The phone scored a raid hit: damage (negative = heal) on the boss, the roll on the boss board. Clamp per boss
-- (Gibbler ±500, Bosco ±3,000, spider ±1,000, Bling Brothers ±1,000). The spider turns giant once it is down to 20 % HP.
-- 1.7: p_bro = the Bling Brother hit (0 Fo Shizzle, 1 Bling-Bling, 2 Boo-Yah); dmg = the three together.
drop function if exists public.rng_raid_hit(text, bigint, int, numeric, int);
create or replace function public.rng_raid_hit(p_token text, p_raid bigint, p_n int, p_ep numeric, p_dmg int, p_bro int default null) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  bs text;
  lim int;
  d int;
  fin boolean := false;
  ko boolean := false;
  h int;
  b int[];
  k int;
  old int;
  cap int;
begin
  if a is null then raise exception 'signed_out'; end if;
  perform 1 from public.rng_raids where id = p_raid for update;
  if not coalesce((select spawned_at is not null and won_at is null and now() < ends_at from public.rng_raids where id = p_raid), false) then
    return json_build_object('ok', false, 'raid', public.rng_raid_info(a));
  end if;
  bs := (select boss from public.rng_raids where id = p_raid);
  lim := case bs when 'bosco' then 3000 when 'spider' then 1000 when 'bling' then 1000 else 500 end;
  d := least(lim, greatest(-lim, coalesce(p_dmg, 0)));
  if bs = 'bling' then
    h := (select hp from public.rng_raids where id = p_raid);
    b := coalesce((select bro from public.rng_raids where id = p_raid), array[0, 0, 0]);
    k := p_bro;
    if k is null or k < 0 or k > 2 or b[k + 1] >= h / 3 + (case when k < h % 3 then 1 else 0 end) then
      k := coalesce((select i from generate_series(0, 2) i where b[i + 1] < h / 3 + (case when i < h % 3 then 1 else 0 end) order by i limit 1), 0);
    end if;
    cap := h / 3 + (case when k < h % 3 then 1 else 0 end);
    old := b[k + 1];
    b[k + 1] := greatest(0, least(cap, old + d));
    ko := old < cap and b[k + 1] >= cap;
    update public.rng_raids set bro = b, dmg = least(hp, b[1] + b[2] + b[3]) where id = p_raid;
  else
    update public.rng_raids set dmg = greatest(0, least(hp, dmg + d)) where id = p_raid;
  end if;
  if bs = 'spider' then
    update public.rng_raids set giant_at = now() where id = p_raid and giant_at is null and dmg * 5 >= hp * 4;   -- ≤ 20 % HP left
  end if;
  if (select dmg >= hp from public.rng_raids where id = p_raid) then
    update public.rng_raids set won_at = now(), final_by = a where id = p_raid;
    fin := true;
  end if;
  insert into public.rng_raid_fighters (raid_id, account_id, rolls, dmg, best_ep, best_n, best_at)
    values (p_raid, a, 1, d, p_ep, p_n, now())
    on conflict (raid_id, account_id) do update set rolls = rng_raid_fighters.rolls + 1, dmg = rng_raid_fighters.dmg + d,
      best_ep = greatest(rng_raid_fighters.best_ep, excluded.best_ep),
      best_n = case when excluded.best_ep > rng_raid_fighters.best_ep then excluded.best_n else rng_raid_fighters.best_n end,
      best_at = case when excluded.best_ep > rng_raid_fighters.best_ep then excluded.best_at else rng_raid_fighters.best_at end;
  if (select count(*) < 25 or min(ep) < p_ep from (select ep from public.rng_raid_top where raid_id = p_raid order by ep desc limit 25) t) then
    insert into public.rng_raid_top (raid_id, account_id, n, ep) values (p_raid, a, p_n, p_ep);
    delete from public.rng_raid_top where raid_id = p_raid and id not in
      (select id from public.rng_raid_top where raid_id = p_raid order by ep desc, id limit 25);
  end if;
  return json_build_object('ok', true, 'final', fin, 'ko', ko, 'raid', public.rng_raid_info(a));
end $$;
revoke all on function public.rng_raid_hit(text, bigint, int, numeric, int, int) from public;
grant execute on function public.rng_raid_hit(text, bigint, int, numeric, int, int) to anon, authenticated;

-- Reactions: + Fo Shizzle, Bling-Bling, Boo-Yah (raid loot, need "rx:<kind>" in the save's owned list, like the Gibbler, Bosco and the spider).
alter table public.rng_reacts drop constraint if exists rng_reacts_kind_check;
alter table public.rng_reacts add constraint rng_reacts_kind_check check (kind in ('jerry', 'hampter', 'bobert', 'gibbler', 'bosco', 'spider', 'ded', 'shizzle', 'bling', 'booyah'));
create or replace function public.rng_react(p_token text, p_event bigint, p_kind text default 'jerry') returns json
  language plpgsql security definer set search_path = public as $$
declare a uuid := public.rng_session(p_token); owner uuid;
begin
  if a is null then raise exception 'signed_out'; end if;
  owner := (select account_id from public.rng_events where id = p_event and at > now() - interval '10 minutes');
  if owner is null then return json_build_object('ok', false, 'error', 'old'); end if;
  if owner = a then return json_build_object('ok', false, 'error', 'own'); end if;
  if p_kind is null or p_kind not in ('jerry', 'hampter', 'bobert', 'gibbler', 'bosco', 'spider', 'ded', 'shizzle', 'bling', 'booyah') then return json_build_object('ok', false, 'error', 'kind'); end if;
  if p_kind in ('gibbler', 'bosco', 'spider', 'shizzle', 'bling', 'booyah') and not coalesce((select (data -> 'owned') ? ('rx:' || p_kind) from public.rng_saves where account_id = a), false) then
    return json_build_object('ok', false, 'error', 'kind');
  end if;
  insert into public.rng_reacts (event_id, from_id, kind) values (p_event, a, p_kind) on conflict (event_id, from_id) do nothing;
  return json_build_object('ok', true);
end $$;
revoke all on function public.rng_react(text, bigint, text) from public;
grant execute on function public.rng_react(text, bigint, text) to anon, authenticated;

-- Everyone needs 1.7.0 (older pages would show the brothers as a Gibbler).
update public.rng_meta set min_ver = greatest(min_ver, 10700) where id;

-- RNGdle Pocket hotfix 01.12.2026: no limit on streak crowns (Nico). Was max 2.
-- crowns = how many days in a row (ending yesterday) this player had the best roll of the day. Safe to run twice.
create or replace function public.rng_board(p_token text) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  today date := (now() at time zone 'Europe/Berlin')::date;
  champ uuid;
  streak int := 0;
  d date;
begin
  if public.rng_session(p_token) is null then raise exception 'signed_out'; end if;
  champ := (select account_id from public.rng_daily where day = today - 1
             order by best_ep desc, reached_at asc limit 1);          -- a tie goes to whoever got there first
  if champ is not null then
    d := today - 1;
    loop
      exit when (select account_id from public.rng_daily where day = d
                  order by best_ep desc, reached_at asc limit 1) is distinct from champ;
      streak := streak + 1;
      d := d - 1;
      exit when streak >= 3650;
    end loop;
  end if;
  return coalesce((
    select json_agg(json_build_object('id', b.account_id, 'username', a.display, 'data', b.data,
                                      'crown', b.account_id = champ,
                                      'crowns', case when b.account_id = champ then streak else 0 end,
                                      'online', coalesce(a.last_seen > now() - interval '100 seconds', false),
                                      'month_daily', coalesce(m.total, 0), 'month_days', coalesce(m.days, 0)))
      from public.rng_board b
      join public.rng_accounts a on a.id = b.account_id
      left join (select account_id, sum(best_ep) as total, count(*) as days
                   from public.rng_daily
                  where day between date_trunc('month', today)::date and today
                  group by account_id) m on m.account_id = b.account_id), '[]'::json);
end $$;

-- RNGdle Pocket 1.7.1 (Nico 02.12.2026). Run AFTER release_v1.7.0_bling.sql. Safe to run twice. Needs no forced update (1.7.0 pages keep working).
-- · Taunt: after your own Mythic / Prismatic roll you can attach one of your reactions to its announcement (rng_taunt, table rng_taunts).
-- · rng_news: a small check-in (every 4 s) only for announcements, reactions and taunts, so they arrive faster (rng_pulse stays every 15 s).
-- · rng_shout returns the event id (for the taunt). Raid Prismatics are announced too (client).
-- · Bling Brothers: a Trash attack turns off the front brother's trick for everyone until the next switch or 5 minutes (rng_bl_off, rng_raids.bl_off_*, sent in rng_news).
-- · Armor Breaker buff: up to −70 % armor for up to 120 s (rng_raid_break allows up to 90 % / 180 s).

create table if not exists public.rng_taunts (
  id         bigserial primary key,
  at         timestamptz not null default now(),
  event_id   bigint not null unique references public.rng_events(id) on delete cascade,
  kind       text not null
);
alter table public.rng_taunts enable row level security;
revoke all on public.rng_taunts from anon, authenticated;
create index if not exists rng_taunts_at on public.rng_taunts (at);

create or replace function public.rng_shout(p_token text, p_n int, p_ep numeric, p_prism boolean default false, p_roll int default null, p_trash boolean default false) returns json
  language plpgsql security definer set search_path = public as $$
declare a uuid := public.rng_session(p_token); eid bigint;
begin
  if a is null then raise exception 'signed_out'; end if;
  delete from public.rng_events where at < now() - interval '1 day';
  if p_roll is not null then
    eid := (select id from public.rng_events where account_id = a and roll = p_roll order by id desc limit 1);
    if eid is not null then return json_build_object('ok', true, 'id', eid); end if;
  end if;
  insert into public.rng_events (account_id, n, ep, prism, roll, trash) values (a, p_n, coalesce(p_ep, 0), coalesce(p_prism, false), p_roll, coalesce(p_trash, false));
  eid := (select max(id) from public.rng_events where account_id = a);
  return json_build_object('ok', true, 'id', eid);
end $$;
revoke all on function public.rng_shout(text, int, numeric, boolean, int, boolean) from public;
grant execute on function public.rng_shout(text, int, numeric, boolean, int, boolean) to anon, authenticated;

-- Your own Mythic / Prismatic announcement (not Trash), at most 2 minutes old, one taunt each; raid reactions need "rx:<kind>" in the save.
create or replace function public.rng_taunt(p_token text, p_event bigint, p_kind text) returns json
  language plpgsql security definer set search_path = public as $$
declare a uuid := public.rng_session(p_token);
begin
  if a is null then raise exception 'signed_out'; end if;
  if not exists (select 1 from public.rng_events where id = p_event and account_id = a and not trash and at > now() - interval '2 minutes') then
    return json_build_object('ok', false, 'error', 'old');
  end if;
  if p_kind is null or p_kind not in ('jerry', 'hampter', 'bobert', 'gibbler', 'bosco', 'spider', 'ded', 'shizzle', 'bling', 'booyah') then return json_build_object('ok', false, 'error', 'kind'); end if;
  if p_kind in ('gibbler', 'bosco', 'spider', 'shizzle', 'bling', 'booyah') and not coalesce((select (data -> 'owned') ? ('rx:' || p_kind) from public.rng_saves where account_id = a), false) then
    return json_build_object('ok', false, 'error', 'kind');
  end if;
  insert into public.rng_taunts (event_id, kind) values (p_event, p_kind) on conflict (event_id) do nothing;
  return json_build_object('ok', true);
end $$;
revoke all on function public.rng_taunt(text, bigint, text) from public;
grant execute on function public.rng_taunt(text, bigint, text) to anon, authenticated;

-- Announcements (others' Mythic / Prismatic / Trash), reactions to yours, others' taunts. Null ids = just the newest ids (first call).
alter table public.rng_raids add column if not exists bl_off_k int, add column if not exists bl_off_at timestamptz;

create or replace function public.rng_bl_off(p_token text, p_raid bigint, p_k int) returns json
  language plpgsql security definer set search_path = public as $$
declare a uuid := public.rng_session(p_token);
begin
  if a is null then raise exception 'signed_out'; end if;
  if p_k is null or p_k not in (0, 1, 2) then return json_build_object('ok', false); end if;
  update public.rng_raids set bl_off_k = p_k, bl_off_at = now()
    where id = p_raid and boss = 'bling' and spawned_at is not null and won_at is null and now() < ends_at;
  return json_build_object('ok', found);
end $$;
revoke all on function public.rng_bl_off(text, bigint, int) from public;
grant execute on function public.rng_bl_off(text, bigint, int) to anon, authenticated;

create or replace function public.rng_news(p_token text, p_ev bigint default null, p_rx bigint default null, p_tt bigint default null) returns json
  language plpgsql security definer set search_path = public as $$
declare a uuid := public.rng_session(p_token);
begin
  if a is null then raise exception 'signed_out'; end if;
  return json_build_object(
    'evmax', (select coalesce(max(id), 0) from public.rng_events),
    'rxmax', (select coalesce(max(id), 0) from public.rng_reacts),
    'ttmax', (select coalesce(max(id), 0) from public.rng_taunts),
    'bloff', (select json_build_object('id', r.id, 'k', r.bl_off_k, 'age', (extract(epoch from now() - r.bl_off_at) * 1000)::bigint)
              from public.rng_raids r where r.bl_off_at > now() - interval '5 minutes' and r.won_at is null order by r.id desc limit 1),
    'ev', case when p_ev is null then '[]'::json else coalesce((select json_agg(x order by x.id) from (
        select e.id, e.account_id as uid, ac.display as by, e.n, e.ep, e.prism, e.trash, t.kind as tt
        from public.rng_events e join public.rng_accounts ac on ac.id = e.account_id left join public.rng_taunts t on t.event_id = e.id
        where e.id > p_ev and e.account_id <> a and e.at > now() - interval '2 minutes'
        order by e.id limit 5) x), '[]'::json) end,
    'rx', case when p_rx is null then '[]'::json else coalesce((select json_agg(y order by y.id) from (
        select r.id, ac.display as by, r.kind, e.n
        from public.rng_reacts r join public.rng_events e on e.id = r.event_id join public.rng_accounts ac on ac.id = r.from_id
        where r.id > p_rx and e.account_id = a and r.at > now() - interval '10 minutes'
        order by r.id limit 10) y), '[]'::json) end,
    'tt', case when p_tt is null then '[]'::json else coalesce((select json_agg(z order by z.id) from (
        select t.id, t.kind, e.id as ev, e.account_id as uid, ac.display as by, e.n, e.ep, e.prism
        from public.rng_taunts t join public.rng_events e on e.id = t.event_id join public.rng_accounts ac on ac.id = e.account_id
        where t.id > p_tt and e.account_id <> a and t.at > now() - interval '2 minutes'
        order by t.id limit 5) z), '[]'::json) end);
end $$;
revoke all on function public.rng_news(text, bigint, bigint, bigint) from public;
grant execute on function public.rng_news(text, bigint, bigint, bigint) to anon, authenticated;

-- Armor Breaker buff (1.7.1): allow up to −90 % and 180 s (the game sends up to 70 % / 120 s).
create or replace function public.rng_raid_break(p_token text, p_raid bigint, p_pct int, p_secs int) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  p int := least(90, greatest(1, coalesce(p_pct, 0)));
  t int := least(180, greatest(1, coalesce(p_secs, 0)));
begin
  if a is null then raise exception 'signed_out'; end if;
  perform 1 from public.rng_raids where id = p_raid for update;
  if not coalesce((select spawned_at is not null and won_at is null and now() < ends_at from public.rng_raids where id = p_raid), false) then
    return json_build_object('ok', false, 'raid', public.rng_raid_info(a));
  end if;
  update public.rng_raids set brk_pct = p, brk_until = now() + make_interval(secs => t)
    where id = p_raid and not coalesce(brk_until > now() and brk_pct > p, false);
  return json_build_object('ok', true, 'raid', public.rng_raid_info(a));
end $$;
revoke all on function public.rng_raid_break(text, bigint, int, int) from public;
grant execute on function public.rng_raid_break(text, bigint, int, int) to anon, authenticated;

notify pgrst, 'reload schema';

-- 1.7.1 More Rolls (Nico 02.12.): every roll counts now (XP, badges, quests, stats) and deals damage (one rng_raid_hit per roll; only the best gets the weapon).
-- 15 levels, Roll 4 times at XV (was X). Old clients still work (they use the best number). Safe to run twice.
create or replace function public.rng_raid_roll(p_token text, p_ver int default null, p_rev int default null) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  sv jsonb;
  fr int; mr int;
  cd numeric;
  nxt timestamptz;
  k int;
  u numeric;
  e numeric;
  pi json;
begin
  if a is null then raise exception 'signed_out'; end if;
  if p_ver < (select min_ver from public.rng_meta) then raise exception 'update_required'; end if;
  sv := (select data from public.rng_saves where account_id = a);
  if p_rev < coalesce((sv ->> 'rev')::int, 0) then return json_build_object('ok', false, 'stale', true); end if;
  if not coalesce((select r.spawned_at is not null and r.won_at is null and now() < r.ends_at
                   from public.rng_raids r where r.wk = public.rng_wk() order by r.id desc limit 1), false) then
    return json_build_object('ok', false, 'over', true, 'raid', public.rng_raid_info(a));
  end if;
  pi := public.rng_party_info(a);
  nxt := (select next_raid_at from public.rng_accounts where id = a);
  if nxt > now() then
    return json_build_object('ok', false, 'wait_ms', greatest(0, ceil(extract(epoch from nxt - now()) * 1000)), 'party', pi -> 'party', 'joined', pi -> 'joined');
  end if;
  fr := least(10, greatest(0, coalesce((sv -> 'up' ->> 'fr')::int, 0)));
  mr := least(15, greatest(0, coalesce((sv -> 'up' ->> 'mr')::int, 0)));
  cd := 10 - (array[0, 1, 1.5, 2, 2.5, 3.5, 4, 4.5, 5, 6, 7.5])[fr + 1];           -- Faster Rolls I–X
  -- Overclock I + II: normal rolls only (Nico 30.11.)
  if coalesce((select party_until > now() from public.rng_meta), false) then cd := cd / 2; end if;   -- Party Potion
  update public.rng_accounts set next_raid_at = now() + make_interval(secs => cd) where id = a and next_raid_at <= now();
  if not found then
    nxt := (select next_raid_at from public.rng_accounts where id = a);
    return json_build_object('ok', false, 'wait_ms', greatest(0, ceil(extract(epoch from nxt - now()) * 1000)), 'party', pi -> 'party', 'joined', pi -> 'joined');
  end if;
  -- More Rolls I–XV (1.7.1, Nico 02.12.): average rolls per level, later levels give more; 2.25 = 2 rolls + 25 % for a 3rd
  u := random();
  e := (array[1, 1.1, 1.2, 1.3, 1.4, 1.5, 1.65, 1.8, 2, 2.25, 2.5, 2.75, 3, 3.33, 3.67, 4])[mr + 1];
  k := floor(e)::int + (u < e - floor(e))::int;
  return json_build_object('ok', true,
    'numbers', (select json_agg(floor(random() * 1000001)::int) from generate_series(1, k)),
    'wait_ms', ceil(cd * 1000), 'party', pi -> 'party', 'joined', pi -> 'joined');
end $$;
revoke all on function public.rng_raid_roll(text, int, int) from public;
grant execute on function public.rng_raid_roll(text, int, int) to anon, authenticated;

-- 1.7.1 Bling Brothers own stats (Nico 02.12.): HP share Fo Shizzle 40 % · Bling-Bling 35 % · Boo-Yah the rest (25 %) (was a third each).
-- Armor is client-side (9 / 12 / 5 per brother standing). Must match blHp() in the game. Safe to run twice.
create or replace function public.rng_bl_cap(h int, k int) returns int language sql immutable as $$
  select (case k when 0 then h::bigint * 40 / 100 when 1 then h::bigint * 35 / 100 else h - h::bigint * 40 / 100 - h::bigint * 35 / 100 end)::int
$$;
revoke all on function public.rng_bl_cap(int, int) from public;
create or replace function public.rng_raid_hit(p_token text, p_raid bigint, p_n int, p_ep numeric, p_dmg int, p_bro int default null) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  bs text;
  lim int;
  d int;
  fin boolean := false;
  ko boolean := false;
  h int;
  b int[];
  k int;
  old int;
  cap int;
begin
  if a is null then raise exception 'signed_out'; end if;
  perform 1 from public.rng_raids where id = p_raid for update;
  if not coalesce((select spawned_at is not null and won_at is null and now() < ends_at from public.rng_raids where id = p_raid), false) then
    return json_build_object('ok', false, 'raid', public.rng_raid_info(a));
  end if;
  bs := (select boss from public.rng_raids where id = p_raid);
  lim := case bs when 'bosco' then 3000 when 'spider' then 1000 when 'bling' then 1000 else 500 end;
  d := least(lim, greatest(-lim, coalesce(p_dmg, 0)));
  if bs = 'bling' then
    h := (select hp from public.rng_raids where id = p_raid);
    b := coalesce((select bro from public.rng_raids where id = p_raid), array[0, 0, 0]);
    k := p_bro;
    if k is null or k < 0 or k > 2 or b[k + 1] >= public.rng_bl_cap(h, k) then
      k := coalesce((select i from generate_series(0, 2) i where b[i + 1] < public.rng_bl_cap(h, i) order by i limit 1), 0);
    end if;
    cap := public.rng_bl_cap(h, k);
    old := b[k + 1];
    b[k + 1] := greatest(0, least(cap, old + d));
    ko := old < cap and b[k + 1] >= cap;
    update public.rng_raids set bro = b, dmg = least(hp, b[1] + b[2] + b[3]) where id = p_raid;
  else
    update public.rng_raids set dmg = greatest(0, least(hp, dmg + d)) where id = p_raid;
  end if;
  if bs = 'spider' then
    update public.rng_raids set giant_at = now() where id = p_raid and giant_at is null and dmg * 5 >= hp * 4;   -- ≤ 20 % HP left
  end if;
  if (select dmg >= hp from public.rng_raids where id = p_raid) then
    update public.rng_raids set won_at = now(), final_by = a where id = p_raid;
    fin := true;
  end if;
  insert into public.rng_raid_fighters (raid_id, account_id, rolls, dmg, best_ep, best_n, best_at)
    values (p_raid, a, 1, d, p_ep, p_n, now())
    on conflict (raid_id, account_id) do update set rolls = rng_raid_fighters.rolls + 1, dmg = rng_raid_fighters.dmg + d,
      best_ep = greatest(rng_raid_fighters.best_ep, excluded.best_ep),
      best_n = case when excluded.best_ep > rng_raid_fighters.best_ep then excluded.best_n else rng_raid_fighters.best_n end,
      best_at = case when excluded.best_ep > rng_raid_fighters.best_ep then excluded.best_at else rng_raid_fighters.best_at end;
  if (select count(*) < 25 or min(ep) < p_ep from (select ep from public.rng_raid_top where raid_id = p_raid order by ep desc limit 25) t) then
    insert into public.rng_raid_top (raid_id, account_id, n, ep) values (p_raid, a, p_n, p_ep);
    delete from public.rng_raid_top where raid_id = p_raid and id not in
      (select id from public.rng_raid_top where raid_id = p_raid order by ep desc, id limit 25);
  end if;
  return json_build_object('ok', true, 'final', fin, 'ko', ko, 'raid', public.rng_raid_info(a));
end $$;
revoke all on function public.rng_raid_hit(text, bigint, int, numeric, int, int) from public;
grant execute on function public.rng_raid_hit(text, bigint, int, numeric, int, int) to anon, authenticated;

notify pgrst, 'reload schema';

-- Loot chance (Nico 04.12.): the base box is guaranteed at 50 raid rolls or 1 % of the boss HP in damage;
-- below that it is a chance (the higher of rolls / 50 and damage / 1 % HP), fixed per player and boss.
-- "Most rolls" box -> most damage. Bosses beaten before this ran keep the old rule (loot_chance = false).
-- Only rows that pay at least one box are sent; 'part' = the base box.
alter table public.rng_raids add column if not exists loot_chance boolean not null default false;
alter table public.rng_raids alter column loot_chance set default true;
update public.rng_raids set loot_chance = true where won_at is null and not loot_chance;

create or replace function public.rng_raid_loot(p_token text) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare a uuid := public.rng_session(p_token);
begin
  if a is null then raise exception 'signed_out'; end if;
  return coalesce((select json_agg(json_build_object('id', y.id, 'boss', y.boss, 'part', y.part, 'starter', y.starter,
                                                     'most', y.most, 'best', y.best, 'final', y.final) order by y.id) from (
    select x.id, x.boss, x.starter, x.most, x.best, x.final,
      case when not x.lc then x.fought or x.starter
           else x.fought and (('x' || substr(md5(x.id::text || ':' || a::text || ':' || x.won_at::text), 1, 8))::bit(32)::bigint / 4294967296.0)
                < least(1.0, greatest(x.rolls / 50.0, x.dmg / greatest(1.0, 0.01 * x.hp))) end as part
    from (
      select r.id, r.boss, r.hp, r.won_at, r.loot_chance as lc,
        f.account_id is not null as fought, coalesce(f.rolls, 0) as rolls, greatest(0, coalesce(f.dmg, 0)) as dmg,
        coalesce(r.starter = a, false) as starter,
        coalesce(a = (select g.account_id from public.rng_raid_fighters g where g.raid_id = r.id
                      order by case when r.loot_chance then g.dmg else g.rolls end desc,
                               case when r.loot_chance then g.rolls else g.dmg end desc limit 1), false) as most,
        coalesce(a = (select g.account_id from public.rng_raid_fighters g where g.raid_id = r.id order by g.best_ep desc, g.best_at limit 1), false) as best,
        coalesce(r.final_by = a, false) as final
      from public.rng_raids r
      left join public.rng_raid_fighters f on f.raid_id = r.id and f.account_id = a
      where r.won_at > now() - interval '14 days' and (r.starter = a or f.account_id is not null)) x) y
    where y.part or y.starter or y.most or y.best or y.final), '[]'::json);
end $$;
revoke all on function public.rng_raid_loot(text) from public;
grant execute on function public.rng_raid_loot(text) to anon, authenticated;

-- Prestige speed in raids (04.12., Nico): levels 90–100 take 0.1 s off the raid cooldown each (max −1 s; Faster Rolls X → 1.5 s).
create or replace function public.rng_raid_roll(p_token text, p_ver int default null, p_rev int default null) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  sv jsonb;
  fr int; mr int; xp numeric; pr int; lv int;
  cd numeric;
  nxt timestamptz;
  k int;
  u numeric;
  e numeric;
  pi json;
begin
  if a is null then raise exception 'signed_out'; end if;
  if p_ver < (select min_ver from public.rng_meta) then raise exception 'update_required'; end if;
  sv := (select data from public.rng_saves where account_id = a);
  if p_rev < coalesce((sv ->> 'rev')::int, 0) then return json_build_object('ok', false, 'stale', true); end if;
  if not coalesce((select r.spawned_at is not null and r.won_at is null and now() < r.ends_at
                   from public.rng_raids r where r.wk = public.rng_wk() order by r.id desc limit 1), false) then
    return json_build_object('ok', false, 'over', true, 'raid', public.rng_raid_info(a));
  end if;
  pi := public.rng_party_info(a);
  nxt := (select next_raid_at from public.rng_accounts where id = a);
  if nxt > now() then
    return json_build_object('ok', false, 'wait_ms', greatest(0, ceil(extract(epoch from nxt - now()) * 1000)), 'party', pi -> 'party', 'joined', pi -> 'joined');
  end if;
  fr := least(10, greatest(0, coalesce((sv -> 'up' ->> 'fr')::int, 0)));
  mr := least(15, greatest(0, coalesce((sv -> 'up' ->> 'mr')::int, 0)));
  cd := 10 - (array[0, 1, 1.5, 2, 2.5, 3.5, 4, 4.5, 5, 6, 7.5])[fr + 1];           -- Faster Rolls I–X
  -- 04.12. (Nico): levels 90–100 take 0.1 s off each (same level math as rng_roll; client presCut)
  xp := case when jsonb_typeof(sv -> 'xp') = 'number' then (sv ->> 'xp')::numeric else 0 end;
  pr := case when jsonb_typeof(sv -> 'pres') = 'number' then least(10, greatest(0, floor((sv ->> 'pres')::numeric)::int)) else 0 end;
  lv := (select count(*) from unnest(array[22100000, 118000000, 312000000, 333000000, 356000000, 380000000, 406000000, 433000000,
                                           463000000, 495000000, 529000000, 565000000, 604000000]) t where xp >= t);
  lv := (array[1, 50, 75, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100])[lv + 1];
  lv := least(lv, 90 + pr);
  if pr > 0 then lv := greatest(lv, 89 + pr); end if;
  cd := cd - 0.1 * least(10, greatest(0, lv - 89));
  -- Overclock I + II: normal rolls only (Nico 30.11.)
  if coalesce((select party_until > now() from public.rng_meta), false) then cd := cd / 2; end if;   -- Party Potion
  update public.rng_accounts set next_raid_at = now() + make_interval(secs => cd) where id = a and next_raid_at <= now();
  if not found then
    nxt := (select next_raid_at from public.rng_accounts where id = a);
    return json_build_object('ok', false, 'wait_ms', greatest(0, ceil(extract(epoch from nxt - now()) * 1000)), 'party', pi -> 'party', 'joined', pi -> 'joined');
  end if;
  -- More Rolls I–XV (1.7.1, Nico 02.12.): average rolls per level, later levels give more; 2.25 = 2 rolls + 25 % for a 3rd
  u := random();
  e := (array[1, 1.1, 1.2, 1.3, 1.4, 1.5, 1.65, 1.8, 2, 2.25, 2.5, 2.75, 3, 3.33, 3.67, 4])[mr + 1];
  k := floor(e)::int + (u < e - floor(e))::int;
  return json_build_object('ok', true,
    'numbers', (select json_agg(floor(random() * 1000001)::int) from generate_series(1, k)),
    'wait_ms', ceil(cd * 1000), 'party', pi -> 'party', 'joined', pi -> 'joined');
end $$;
revoke all on function public.rng_raid_roll(text, int, int) from public;
grant execute on function public.rng_raid_roll(text, int, int) to anon, authenticated;


-- Farty Party (04.12.2026): Marty Party now starts a Farty Party = a party (2× speed) for 2 min per person online
-- (you included; adds to a running party), people who join during it add 2 min, quests finished during it pay 2× (client).
alter table public.rng_meta add column if not exists farty_until timestamptz;

create or replace function public.rng_party_info(a uuid) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare joined boolean;
begin
  update public.rng_meta
     set party_until = party_until + case when farty_until > now() then interval '2 minutes' else interval '1 minute' end,
         farty_until = case when farty_until > now() then farty_until + interval '2 minutes' else farty_until end,
         party_ids = party_ids || a
   where id and party_until > now() and not (a = any(party_ids));
  joined := found;
  return json_build_object('joined', joined,
    'party', (select case when m.party_until > now() then json_build_object(
                'left_ms', ceil(extract(epoch from m.party_until - now()) * 1000),
                'farty_ms', case when m.farty_until > now() then ceil(extract(epoch from m.farty_until - now()) * 1000) else 0 end,
                'by', (select display from public.rng_accounts where id = m.party_by),
                'n', cardinality(m.party_ids),
                'mine', m.party_by = a) end
              from public.rng_meta m where m.id));
end $$;
revoke all on function public.rng_party_info(uuid) from public, anon, authenticated;

create or replace function public.rng_farty_start(p_token text, p_req text default null) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare a uuid := public.rng_session(p_token); here int; dur interval;
begin
  if a is null then raise exception 'signed_out'; end if;
  if p_req is not null and exists (select 1 from public.rng_meta where id and party_req = p_req and party_by = a) then
    return public.rng_pulse(p_token, true);                         -- asked again after a lost answer: it's already counted
  end if;
  update public.rng_accounts set last_seen = now() where id = a;
  here := (select count(*) from public.rng_accounts where last_seen > now() - interval '100 seconds');   -- you included
  dur := greatest(here, 1) * interval '2 minutes';
  update public.rng_meta
     set party_ids = case when party_until > now()
                          then array(select distinct x from unnest(party_ids || array(select id from public.rng_accounts where last_seen > now() - interval '100 seconds')) x)
                          else array(select id from public.rng_accounts where last_seen > now() - interval '100 seconds') end,
         party_until = greatest(coalesce(party_until, now()), now()) + dur,
         farty_until = greatest(coalesce(farty_until, now()), now()) + dur,
         party_by = a, party_req = p_req
   where id;
  return public.rng_pulse(p_token, true);
end $$;
revoke all on function public.rng_farty_start(text, text) from public;
grant execute on function public.rng_farty_start(text, text) to anon, authenticated;

-- Critical Hit + Critical Damage (05.12., Nico): crits do up to ×4 damage, so the hit clamp goes ×4. Safe to run twice.
create or replace function public.rng_raid_hit(p_token text, p_raid bigint, p_n int, p_ep numeric, p_dmg int, p_bro int default null) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  bs text;
  lim int;
  d int;
  fin boolean := false;
  ko boolean := false;
  h int;
  b int[];
  k int;
  old int;
  cap int;
begin
  if a is null then raise exception 'signed_out'; end if;
  perform 1 from public.rng_raids where id = p_raid for update;
  if not coalesce((select spawned_at is not null and won_at is null and now() < ends_at from public.rng_raids where id = p_raid), false) then
    return json_build_object('ok', false, 'raid', public.rng_raid_info(a));
  end if;
  bs := (select boss from public.rng_raids where id = p_raid);
  lim := case bs when 'bosco' then 12000 when 'spider' then 4000 when 'bling' then 4000 else 2000 end;   -- 05.12. crits (up to ×4): was 3000 / 1000 / 1000 / 500
  d := least(lim, greatest(-lim, coalesce(p_dmg, 0)));
  if bs = 'bling' then
    h := (select hp from public.rng_raids where id = p_raid);
    b := coalesce((select bro from public.rng_raids where id = p_raid), array[0, 0, 0]);
    k := p_bro;
    if k is null or k < 0 or k > 2 or b[k + 1] >= public.rng_bl_cap(h, k) then
      k := coalesce((select i from generate_series(0, 2) i where b[i + 1] < public.rng_bl_cap(h, i) order by i limit 1), 0);
    end if;
    cap := public.rng_bl_cap(h, k);
    old := b[k + 1];
    b[k + 1] := greatest(0, least(cap, old + d));
    ko := old < cap and b[k + 1] >= cap;
    update public.rng_raids set bro = b, dmg = least(hp, b[1] + b[2] + b[3]) where id = p_raid;
  else
    update public.rng_raids set dmg = greatest(0, least(hp, dmg + d)) where id = p_raid;
  end if;
  if bs = 'spider' then
    update public.rng_raids set giant_at = now() where id = p_raid and giant_at is null and dmg * 5 >= hp * 4;   -- ≤ 20 % HP left
  end if;
  if (select dmg >= hp from public.rng_raids where id = p_raid) then
    update public.rng_raids set won_at = now(), final_by = a where id = p_raid;
    fin := true;
  end if;
  insert into public.rng_raid_fighters (raid_id, account_id, rolls, dmg, best_ep, best_n, best_at)
    values (p_raid, a, 1, d, p_ep, p_n, now())
    on conflict (raid_id, account_id) do update set rolls = rng_raid_fighters.rolls + 1, dmg = rng_raid_fighters.dmg + d,
      best_ep = greatest(rng_raid_fighters.best_ep, excluded.best_ep),
      best_n = case when excluded.best_ep > rng_raid_fighters.best_ep then excluded.best_n else rng_raid_fighters.best_n end,
      best_at = case when excluded.best_ep > rng_raid_fighters.best_ep then excluded.best_at else rng_raid_fighters.best_at end;
  if (select count(*) < 25 or min(ep) < p_ep from (select ep from public.rng_raid_top where raid_id = p_raid order by ep desc limit 25) t) then
    insert into public.rng_raid_top (raid_id, account_id, n, ep) values (p_raid, a, p_n, p_ep);
    delete from public.rng_raid_top where raid_id = p_raid and id not in
      (select id from public.rng_raid_top where raid_id = p_raid order by ep desc, id limit 25);
  end if;
  return json_build_object('ok', true, 'final', fin, 'ko', ko, 'raid', public.rng_raid_info(a));
end $$;
revoke all on function public.rng_raid_hit(text, bigint, int, numeric, int, int) from public;
grant execute on function public.rng_raid_hit(text, bigint, int, numeric, int, int) to anon, authenticated;

notify pgrst, 'reload schema';

-- 05.12. Armor Breaker stacks (Nico): breaks from different players multiply (30 % + 30 % → 51 % off), each with its own timer;
--   a player's new break replaces their own. Total capped at 90 %. rng_raids.brks = [{a, p, u (ms)}]; raid info 'brks' = [[pct, ms left, uid]].
--   brk / brk_ms still sent (combined %, time to the first one running out) for open old pages. Safe to run twice.
alter table public.rng_raids add column if not exists brks jsonb not null default '[]'::jsonb;

create or replace function public.rng_raid_info(a uuid) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare rid bigint := (select id from public.rng_raids where wk = public.rng_wk() order by id desc limit 1);
  n numeric := floor(extract(epoch from now()) * 1000);
begin
  if rid is null then return null; end if;
  return (select json_build_object(
    'id', r.id, 'boss', r.boss, 'hp', r.hp, 'dmg', r.dmg,
    'parts', coalesce((select json_agg(p.part order by p.at) from public.rng_raid_parts p where p.raid_id = r.id), '[]'::json),
    'found', coalesce((select json_object_agg(p.part, json_build_object('by', ac.display, 'uid', p.account_id)) from public.rng_raid_parts p
                       left join public.rng_accounts ac on ac.id = p.account_id where p.raid_id = r.id), '{}'::json),
    'fight', r.spawned_at is not null and r.won_at is null and now() < r.ends_at,
    'spawned', case when r.spawned_at is null then null else floor(extract(epoch from r.spawned_at) * 1000) end,
    'ends', case when r.ends_at is null then null else floor(extract(epoch from r.ends_at) * 1000) end,
    'won', r.won_at is not null,
    'giant', r.giant_at is not null,
    'bro', case when r.boss = 'bling' then to_json(coalesce(r.bro, array[0, 0, 0])) else null end,
    'brk', case when r.brk_until > now() then r.brk_pct else 0 end,
    'brk_ms', case when r.brk_until > now() then ceil(extract(epoch from r.brk_until - now()) * 1000) else 0 end,
    'brks', coalesce((select json_agg(json_build_array((e->>'p')::int, ceil((e->>'u')::numeric - n), e->>'a'))
                      from jsonb_array_elements(r.brks) e where (e->>'u')::numeric > n), '[]'::json),
    'starter', (select display from public.rng_accounts where id = r.starter),
    'beaten', (select count(*) from public.rng_raids x where x.wk = r.wk and x.won_at is not null),
    'beaten_b', (select count(*) from public.rng_raids x where x.wk = r.wk and x.won_at is not null and x.boss = 'bosco'),
    'beaten_s', (select count(*) from public.rng_raids x where x.wk = r.wk and x.won_at is not null and x.boss = 'spider'),
    'beaten_l', (select count(*) from public.rng_raids x where x.wk = r.wk and x.won_at is not null and x.boss = 'bling'),
    'next', public.rng_raid_next(r.wk),
    'mine', (select json_build_object('rolls', f.rolls, 'dmg', f.dmg) from public.rng_raid_fighters f where f.raid_id = r.id and f.account_id = a))
    from public.rng_raids r where r.id = rid);
end $$;
revoke all on function public.rng_raid_info(uuid) from public, anon, authenticated;


create or replace function public.rng_raid_break(p_token text, p_raid bigint, p_pct int, p_secs int) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  p int := least(90, greatest(1, coalesce(p_pct, 0)));
  t int := least(180, greatest(1, coalesce(p_secs, 0)));
  n numeric := floor(extract(epoch from now()) * 1000);
begin
  if a is null then raise exception 'signed_out'; end if;
  perform 1 from public.rng_raids where id = p_raid for update;
  if not coalesce((select spawned_at is not null and won_at is null and now() < ends_at from public.rng_raids where id = p_raid), false) then
    return json_build_object('ok', false, 'raid', public.rng_raid_info(a));
  end if;
  update public.rng_raids set brks = coalesce((select jsonb_agg(e) from jsonb_array_elements(brks) e where (e->>'u')::numeric > n and e->>'a' <> a::text), '[]'::jsonb)
      || jsonb_build_array(jsonb_build_object('a', a::text, 'p', p, 'u', n + t * 1000))
    where id = p_raid;
  update public.rng_raids set
      brk_pct = least(90, round(100 * (1 - (select exp(sum(ln(1 - (e->>'p')::numeric / 100))) from jsonb_array_elements(brks) e))))::int,
      brk_until = now() + make_interval(secs => ((select min((e->>'u')::numeric) from jsonb_array_elements(brks) e) - n) / 1000.0)
    where id = p_raid;
  return json_build_object('ok', true, 'raid', public.rng_raid_info(a));
end $$;
revoke all on function public.rng_raid_break(text, bigint, int, int) from public;
grant execute on function public.rng_raid_break(text, bigint, int, int) to anon, authenticated;

notify pgrst, 'reload schema';

-- ============================================================================
-- RNGdle Pocket v1.8.0: THE TIME LORD (raid boss 5, the final boss) + prisms (the ??? tab) + boss variants + scaling 1.3×
-- Run it together with the 1.8.0 game push (APP_VERSION 1.8.0): the last line makes everyone update.
--
-- Prisms (Nico 08.12.): 8 prisms, the 6 rainbow colours + Light + Dark, very rare drops (the phone decides the chance, like
--   raid parts), found for the whole server. They always come in this order: red, orange, yellow, green, blue, violet, light,
--   dark. 08.12. evening (Nico): only found while fighting a boss variant (raid attacks on it; the server takes a find while a
--   variant fights or up to 10 min after). 09.12. (Nico): a part rolled in a fight comes at the END of that fight (beaten or the
--   week ended), max 1 per player per fight (rng_prism_pend → rng_prism_deliver); the boss brings it on the finder's phone
--   (rng_prism_got = shown + 500 prisms paid). With the 8th on the altar THE TIME LORD comes by himself as soon as no boss is
--   fighting: the boss is beaten or the week ended (not when a COWARDLY boss fled; rng_tl_check, run with every raid info). The prisms are used up.
-- The Time Lord: 2,629,746 HP (a month in seconds), always (Nico 09.12.). He leaves after 7 days if he
--   isn't beaten (Nico 08.12.; the prisms are used up either way). While he is here the weekly bosses wait (no parts drop,
--   part hunts in progress stay). He gets older in 3 ages (the HP minus 1 split in thirds; an age never comes back: heals stop
--   at the start of the age he is on). The last HP: immune, every attack adds 1 to the Paradox; only the Paradox's shot ends
--   him ("time's up"). Paradox (0–100, for everyone): parries add 1–3, attacks on the last HP add 1; at 100 it fires at once:
--   0.5 % of his HP (or the final shot).
-- His goons (Nico 09.12.: they change more often, they are variants): one of the four ded gods in a prism colour guards him,
--   with that variant's ability. His clock brings the next one every 3 min (young), 2 min, 1 min (old); a new age = a new goon
--   at once; none on the last HP. Goon n: colour = the altar ring clockwise from 12 (light, red, orange, yellow, dark, green,
--   blue, violet), boss = Gibbler, Bosco, Spider, Bling Brothers shifted by one every full turn. Every goon has a bar (h / 1750
--   per minute of its clock; Nico 09.12.: more HP, was / 3500); hits count on it and on him. Broken = he is EXPOSED (your hits ×2) until the next goon. Server
--   abilities: red BERSERK (clamp × 3), green HEALTHY (its bar heals 5 % every 15 s), blue FROSTY (ice = a quarter of its bar
--   takes the hits first; those never reach him), violet COWARDLY (at half its bar it runs: the next goon comes now), dark
--   UNDYING (breaks once, rises with 25 %). The phone does Ticklish / Hungry / Electric / Berserk ×3 / EXPOSED ×2.
-- Boss variants (Nico 08.12. evening + 09.12.): only on a rebeat (that boss was already beaten this week); then a variant
--   with 50 %, and always when the boss before was not one;
--   one of 8 colours at random. Variants: × 1.6 HP (Berserk × 3.2) in place of that fight's × 1.3 step (Nico 09.12.). Phone: recolour + Ticklish / Hungry / Electric / the
--   Berserk ×3; server: red BERSERK (clamp × 3), green HEALTHY (heals 0.5 % HP every 15 min), blue FROSTY (ice shield 1 % HP,
--   refreezes every 10 min), violet COWARDLY (at 50 % HP it flees once: its parts must be found again, it comes back at 50 %),
--   dark UNDYING (dies once, rises again as UNDED with 25 % HP). Clocks run from the summon (rng_var_tick).
-- Scaling (Nico 08.12. evening): every weekly boss × 1.3 per own win (the Time Lord always the same, Nico 09.12.) (was × 1.8 live, × 1.5 in the first draft).
-- Reactions "tlstab", "tlfridge", "tldead" (09.12.: no "timelord" one) (Time Box loot, owned as "rx:<kind>").
-- Safe to run twice.
-- ============================================================================

alter table public.rng_raids add column if not exists variant text;                        -- boss variant colour (null = normal)
alter table public.rng_raids add column if not exists chg int not null default 0;          -- Paradox charge (0–100)
alter table public.rng_raids add column if not exists gc_n int not null default 0;         -- Paradox shots in this raid
alter table public.rng_raids add column if not exists gc_by uuid references public.rng_accounts(id) on delete set null;
alter table public.rng_raids add column if not exists gc_at timestamptz;
alter table public.rng_raids add column if not exists gc_dmg int not null default 0;       -- the last shot's damage
alter table public.rng_raids add column if not exists v_n int not null default 0;          -- HEALTHY: heals done · FROSTY: shield round
alter table public.rng_raids add column if not exists v_sh int not null default 0;         -- FROSTY: shield used this round
alter table public.rng_raids add column if not exists fled_at timestamptz;                 -- COWARDLY: when it fled (once)
alter table public.rng_raids add column if not exists rez_at timestamptz;                  -- UNDYING: when it rose as UNDED (once)
alter table public.rng_raids add column if not exists g_n int not null default 0;          -- the Time Lord's goon: its number (colour + boss follow from it)
alter table public.rng_raids add column if not exists g_at timestamptz;                    -- when it came (null = none: not yet, or the last HP)
alter table public.rng_raids add column if not exists g_z int not null default 0;          -- his age when it came (its clock: 3 / 2 / 1 min)
alter table public.rng_raids add column if not exists g_hp int not null default 0;         -- its bar
alter table public.rng_raids add column if not exists g_dmg int not null default 0;        -- damage on its bar
alter table public.rng_raids add column if not exists g_sh int not null default 0;         -- FROSTY: ice left
alter table public.rng_raids add column if not exists g_hl int not null default 0;         -- HEALTHY: heals done
alter table public.rng_raids add column if not exists g_rez boolean not null default false;   -- UNDYING: rose once
alter table public.rng_raids add column if not exists g_brk timestamptz;                   -- broken (he is EXPOSED until the next goon)
alter table public.rng_raid_fighters add column if not exists parry_at timestamptz;
alter table public.rng_raid_fighters add column if not exists parries int not null default 0;

create table if not exists public.rng_prisms (
  id         bigserial primary key,
  color      text not null,
  account_id uuid references public.rng_accounts(id) on delete set null,   -- who found it
  req        text,
  at         timestamptz not null default now(),
  raid_id    bigint references public.rng_raids(id) on delete set null      -- offered to this Time Lord (null = on the altar)
);
create index if not exists rng_prisms_altar on public.rng_prisms (raid_id, id);
alter table public.rng_prisms enable row level security;
revoke all on public.rng_prisms from anon, authenticated;
-- 09.12. (Nico): a part rolled in a fight waits here until that fight is over (max 1 per player per fight), then goes on the
-- altar (rng_prism_deliver). from_raid = the fight it was rolled in (its boss brings it); paid_at = the finder's phone showed it
-- and paid the 500 prisms (rng_prism_got).
create table if not exists public.rng_prism_pend (
  account_id uuid not null references public.rng_accounts(id) on delete cascade,
  raid_id    bigint not null references public.rng_raids(id) on delete cascade,
  req        text,
  at         timestamptz not null default now(),
  primary key (account_id, raid_id)
);
alter table public.rng_prism_pend enable row level security;
revoke all on public.rng_prism_pend from anon, authenticated;
alter table public.rng_prisms add column if not exists from_raid bigint references public.rng_raids(id) on delete set null;
alter table public.rng_prisms add column if not exists paid_at timestamptz;
update public.rng_prisms set paid_at = at where paid_at is null and from_raid is null;     -- found the old way (paid at once)

-- Boss HP: weekly bosses base × 1.3^(wins of that boss in week w); the Time Lord always 2,629,746 (Nico 09.12.).
create or replace function public.rng_boss_hp(b text, w date default public.rng_wk()) returns int
  language sql stable security definer set search_path = public as $$
  select least(2000000000, round(case when b = 'timelord'
    then 2629746
    else (case b when 'bosco' then 77777 when 'spider' then 198500 when 'bling' then 365247 else 20457 end)
         * power(1.3, (select count(*) from public.rng_raids where boss = b and won_at is not null and wk = w)) end))::int $$;
revoke all on function public.rng_boss_hp(text, date) from public, anon, authenticated;

-- Variant HP: × 1.6, BERSERK (red) × 3.2 (Nico: twice the 1.6).
create or replace function public.rng_var_x(v text) returns numeric
  language sql immutable as $$ select case when v is null then 1.0 when v = 'red' then 3.2 else 1.6 end $$;
revoke all on function public.rng_var_x(text) from public, anon, authenticated;

-- 09.12. (Nico): a variant's step replaces the normal × 1.3 step: base × 1.3^(wins − 1) × 1.6 (Berserk × 3.2); normal bosses base × 1.3^wins.
create or replace function public.rng_raids_hp() returns trigger
  language plpgsql security definer set search_path = public as $$
declare n int;
begin
  if new.boss in ('gibbler', 'bosco', 'spider', 'bling') and new.variant is not null then
    n := (select count(*) from public.rng_raids where boss = new.boss and won_at is not null and wk = new.wk);
    new.hp := least(2000000000, round((case new.boss when 'bosco' then 77777 when 'spider' then 198500 when 'bling' then 365247 else 20457 end)
                * power(1.3, greatest(0, n - 1)) * public.rng_var_x(new.variant)))::int;
  elsif new.boss in ('gibbler', 'bosco', 'spider', 'bling', 'timelord') then
    new.hp := public.rng_boss_hp(new.boss, new.wk);
  end if;
  if new.boss = 'bling' and new.bro is null then new.bro := array[0, 0, 0]; end if;
  return new;
end $$;
revoke all on function public.rng_raids_hp() from public, anon, authenticated;

-- Which weekly boss comes next in week w (the Time Lord doesn't count): the newest weekly raid's boss while it isn't beaten,
-- else the next one in the circle Gibbler → Bosco → Spider → Bling Brothers → Gibbler. No raid yet = the Gibbler.
create or replace function public.rng_raid_next(w date) returns text
  language sql stable security definer set search_path = public as $$
  select coalesce((select case when r.won_at is null then r.boss when r.boss = 'gibbler' then 'bosco' when r.boss = 'bosco' then 'spider'
                               when r.boss = 'spider' then 'bling' else 'gibbler' end
                   from public.rng_raids r where r.wk = w and r.boss <> 'timelord' order by r.id desc limit 1), 'gibbler') $$;
revoke all on function public.rng_raid_next(date) from public, anon, authenticated;

-- The raid everyone sees: the Time Lord while he is here; after his defeat he stays on screen for 30 min (unless a weekly
-- boss is fighting by then); else this week's newest weekly raid.
create or replace function public.rng_raid_cur() returns bigint
  language plpgsql stable security definer set search_path = public as $$
declare tl bigint; wr bigint; tw bigint;
begin
  tl := (select id from public.rng_raids where boss = 'timelord' and spawned_at is not null and won_at is null and now() < ends_at order by id desc limit 1);
  if tl is not null then return tl; end if;
  wr := (select id from public.rng_raids where wk = public.rng_wk() and boss <> 'timelord' order by id desc limit 1);
  tw := (select id from public.rng_raids where boss = 'timelord' and won_at > now() - interval '30 minutes' order by won_at desc limit 1);
  if tw is not null and not coalesce((select spawned_at is not null and won_at is null and now() < ends_at from public.rng_raids where id = wr), false) then
    return tw;
  end if;
  return wr;
end $$;
revoke all on function public.rng_raid_cur() from public, anon, authenticated;

-- The Time Lord's ages: 0–2, 3 = the last HP. h = his HP; (h − 1) is split in thirds (same sums on the phone: tlB()).
create or replace function public.rng_tl_seg(h int, d int) returns int
  language sql immutable as $$
  select count(*)::int from unnest(array[1, 2, 3]) c where d >= ((h - 1)::bigint * c / 3) $$;
create or replace function public.rng_tl_floor(h int, d int) returns int
  language sql immutable as $$
  select coalesce(max(f), 0)::int from (select ((h - 1)::bigint * c / 3) f from unnest(array[0, 1, 2, 3]) c) x where f <= d $$;
revoke all on function public.rng_tl_seg(int, int) from public, anon, authenticated;
revoke all on function public.rng_tl_floor(int, int) from public, anon, authenticated;

-- His goons (09.12.): goon n's colour (the altar ring clockwise from 12) and boss (shifted by one every full turn), its clock
-- (seconds, by his age) and its bar. Same on the phone: tlGCol(), tlGBoss(), TL_GLEN, tlGHp().
create or replace function public.rng_tl_gcol(n int) returns text
  language sql immutable as $$ select (array['light', 'red', 'orange', 'yellow', 'dark', 'green', 'blue', 'violet'])[1 + (n % 8)] $$;
create or replace function public.rng_tl_gboss(n int) returns text
  language sql immutable as $$ select (array['gibbler', 'bosco', 'spider', 'bling'])[1 + ((n + n / 8) % 4)] $$;
create or replace function public.rng_tl_glen(z int) returns int
  language sql immutable as $$ select case when z <= 0 then 180 when z = 1 then 120 else 60 end $$;
create or replace function public.rng_tl_ghp(h int, z int) returns int
  language sql immutable as $$ select greatest(1, round(h::numeric * (case when z <= 0 then 3 when z = 1 then 2 else 1 end) / 1750))::int $$;
revoke all on function public.rng_tl_gcol(int) from public, anon, authenticated;
revoke all on function public.rng_tl_gboss(int) from public, anon, authenticated;
revoke all on function public.rng_tl_glen(int) from public, anon, authenticated;
revoke all on function public.rng_tl_ghp(int, int) from public, anon, authenticated;

-- Goon n comes at t (his age z): a full bar, FROSTY's ice, nothing broken.
create or replace function public.rng_tl_gnew(rid bigint, n int, t timestamptz, z int) returns void
  language sql security definer set search_path = public as $$
  update public.rng_raids set g_n = n, g_at = t, g_z = z, g_hp = public.rng_tl_ghp(hp, z), g_dmg = 0,
    g_sh = case when public.rng_tl_gcol(n) = 'blue' then greatest(1, public.rng_tl_ghp(hp, z) / 4) else 0 end,
    g_hl = 0, g_rez = false, g_brk = null where id = rid $$;
revoke all on function public.rng_tl_gnew(bigint, int, timestamptz, int) from public, anon, authenticated;

-- His clock, applied when someone looks or hits (rng_var_tick): the first goon comes with the summon; when its time is up the
-- next one comes (missed turns are skipped, nothing happens while nobody looks); he aged = a new goon at once; the last HP =
-- no goon. HEALTHY's bar heals 5 % every 15 s while it stands. Takes the row lock only when something changes.
create or replace function public.rng_tl_tick(rid bigint) returns void
  language plpgsql security definer set search_path = public as $$
declare
  r public.rng_raids;
  z int;
  len int;
  k int;
begin
  for pass in 1..2 loop
    r := (select x from public.rng_raids x where x.id = rid);
    if r.id is null or r.boss <> 'timelord' or r.spawned_at is null or r.won_at is not null or now() >= r.ends_at then return; end if;
    z := public.rng_tl_seg(r.hp, r.dmg);
    len := public.rng_tl_glen(z);
    if z >= 3 then
      if r.g_at is null then return; end if;
    elsif r.g_at is not null and r.g_z = z and now() < r.g_at + make_interval(secs => len)
          and not (public.rng_tl_gcol(r.g_n) = 'green' and r.g_brk is null and floor(extract(epoch from now() - r.g_at) / 15)::int > r.g_hl) then
      return;                                                                -- nothing to do
    end if;
    exit when pass = 2;
    perform 1 from public.rng_raids where id = rid for update;              -- then look again under the lock
  end loop;
  if z >= 3 then                                                             -- the last HP: his goons are gone
    update public.rng_raids set g_at = null, g_brk = null, g_sh = 0 where id = rid;
    return;
  end if;
  if r.g_at is null then                                                     -- the first goon came with the summon
    k := greatest(0, floor(extract(epoch from now() - r.spawned_at) / len)::int);
    perform public.rng_tl_gnew(rid, r.g_n + k, r.spawned_at + make_interval(secs => k * len), z);
  elsif r.g_z <> z then                                                      -- he aged: a new goon at once
    perform public.rng_tl_gnew(rid, r.g_n + 1, now(), z);
  elsif now() >= r.g_at + make_interval(secs => len) then                    -- its time is up
    k := floor(extract(epoch from now() - r.g_at) / len)::int;
    perform public.rng_tl_gnew(rid, r.g_n + k, r.g_at + make_interval(secs => k * len), z);
  end if;
  r := (select x from public.rng_raids x where x.id = rid);
  if public.rng_tl_gcol(r.g_n) = 'green' and r.g_brk is null then           -- HEALTHY
    k := floor(extract(epoch from now() - r.g_at) / 15)::int;
    if k > r.g_hl then
      update public.rng_raids set g_dmg = greatest(0, g_dmg - (k - g_hl) * greatest(1, round(g_hp * 0.05)::int)), g_hl = k where id = rid;
    end if;
  end if;
end $$;
revoke all on function public.rng_tl_tick(bigint) from public, anon, authenticated;

-- The Paradox fires when it is full (the caller holds the raid row lock). Returns the shot's damage (0 = not full).
create or replace function public.rng_tl_fire(rid bigint, a uuid) returns int
  language plpgsql security definer set search_path = public as $$
declare
  h int := (select hp from public.rng_raids where id = rid);
  d0 int := (select dmg from public.rng_raids where id = rid);
  shot int;
begin
  if coalesce((select chg from public.rng_raids where id = rid), 0) < 100 then return 0; end if;
  shot := case when d0 >= h - 1 then h - d0 else least(h - 1 - d0, greatest(1, round(h * 0.005)::int)) end;   -- the last HP: the final shot
  update public.rng_raids set chg = 0, gc_n = gc_n + 1, gc_by = a, gc_at = now(), gc_dmg = shot, dmg = least(hp, dmg + shot) where id = rid;
  insert into public.rng_raid_fighters (raid_id, account_id, rolls, dmg) values (rid, a, 0, shot)
    on conflict (raid_id, account_id) do update set dmg = rng_raid_fighters.dmg + excluded.dmg;
  if d0 + shot >= h then update public.rng_raids set won_at = now(), final_by = a where id = rid; end if;
  return shot;
end $$;
revoke all on function public.rng_tl_fire(bigint, uuid) from public, anon, authenticated;

-- Boss variant clocks (from the summon), applied when someone looks or hits: HEALTHY heals 0.5 % HP every 15 min (the Bling
-- Brothers: the ones still standing, front first; a knocked-out brother stays down), FROSTY's shield refreezes every 10 min.
create or replace function public.rng_var_tick(rid bigint) returns void
  language plpgsql security definer set search_path = public as $$
declare
  v text := (select variant from public.rng_raids where id = rid and boss <> 'timelord' and spawned_at is not null and won_at is null and now() < ends_at);
  sp timestamptz;
  k int;
  n int;
  h int;
  amt int;
  cut int;
  b int[];
begin
  if (select boss = 'timelord' from public.rng_raids where id = rid) then perform public.rng_tl_tick(rid); return; end if;   -- 09.12.: his goons' clock
  if v is null or v not in ('green', 'blue') then return; end if;
  sp := (select spawned_at from public.rng_raids where id = rid);
  if v = 'blue' then
    k := floor(extract(epoch from now() - sp) / 600)::int;
    update public.rng_raids set v_n = k, v_sh = 0 where id = rid and v_n < k;
    return;
  end if;
  k := floor(extract(epoch from now() - sp) / 900)::int;
  if k <= (select v_n from public.rng_raids where id = rid) then return; end if;
  perform 1 from public.rng_raids where id = rid for update;
  n := (select v_n from public.rng_raids where id = rid);
  if k <= n then return; end if;
  h := (select hp from public.rng_raids where id = rid);
  amt := (k - n) * greatest(1, round(h * 0.005)::int);
  if (select boss = 'bling' from public.rng_raids where id = rid) then
    b := coalesce((select bro from public.rng_raids where id = rid), array[0, 0, 0]);
    for i in 0..2 loop
      exit when amt <= 0;
      if b[i + 1] < public.rng_bl_cap(h, i) then cut := least(amt, b[i + 1]); b[i + 1] := b[i + 1] - cut; amt := amt - cut; end if;
    end loop;
    update public.rng_raids set bro = b, dmg = least(hp, b[1] + b[2] + b[3]), v_n = k where id = rid;
  else
    update public.rng_raids set dmg = greatest(0, dmg - amt), v_n = k where id = rid;
  end if;
end $$;
revoke all on function public.rng_var_tick(bigint) from public, anon, authenticated;

-- 09.12.: parts waiting for the end of their fight go on the altar once it is over (beaten, or the week ended), in the order
-- they were rolled, the next colour each. A full altar: the rest wait until the Time Lord took the 8 (rng_prism_find counts
-- waiting parts, so this is rare). Run first in rng_tl_check (the 8th can bring him at once). Never waits for a lock.
create or replace function public.rng_prism_deliver() returns void
  language plpgsql security definer set search_path = public as $$
declare
  p record;
  c text;
begin
  if not exists (select 1 from public.rng_prism_pend d join public.rng_raids r on r.id = d.raid_id
                 where r.won_at is not null or now() >= r.ends_at) then return; end if;
  if not pg_try_advisory_xact_lock(6662) then return; end if;               -- the prism lock (rng_prism_find, rng_prism_got)
  for p in select d.account_id, d.raid_id, d.req from public.rng_prism_pend d join public.rng_raids r on r.id = d.raid_id
           where r.won_at is not null or now() >= r.ends_at order by d.at, d.raid_id loop
    c := (select x from unnest(array['red', 'orange', 'yellow', 'green', 'blue', 'violet', 'light', 'dark']) with ordinality t(x, i)
          where x not in (select color from public.rng_prisms where raid_id is null) order by i limit 1);
    exit when c is null;
    insert into public.rng_prisms (color, account_id, req, from_raid) values (c, p.account_id, p.req, p.raid_id);
    delete from public.rng_prism_pend where account_id = p.account_id and raid_id = p.raid_id;
  end loop;
end $$;
revoke all on function public.rng_prism_deliver() from public, anon, authenticated;

-- The Time Lord comes by himself: 8 prisms on the altar and no boss fighting (beaten or the week is over; a COWARDLY boss that fled
-- and isn't beaten yet keeps him waiting, Nico 08.12.). The finder of
-- the last prism counts as the one who summoned him. Never waits for a lock (a busy lock = the next look does it).
create or replace function public.rng_tl_check() returns void
  language plpgsql security definer set search_path = public as $$
declare
  w date := public.rng_wk();
  rid bigint;
  st uuid;
begin
  perform public.rng_prism_deliver();                                        -- 09.12.: parts from fights that are over
  if (select count(*) from public.rng_prisms where raid_id is null) < 8 then return; end if;
  if exists (select 1 from public.rng_raids where (spawned_at is not null or fled_at is not null) and won_at is null and now() < ends_at) then return; end if;
  if not pg_try_advisory_xact_lock(6661) then return; end if;                -- the same lock as raid parts (one summon at a time)
  if (select count(*) from public.rng_prisms where raid_id is null) < 8 then return; end if;
  if exists (select 1 from public.rng_raids where (spawned_at is not null or fled_at is not null) and won_at is null and now() < ends_at) then return; end if;
  st := (select account_id from public.rng_prisms where raid_id is null order by id desc limit 1);
  insert into public.rng_raids (wk, boss, hp, spawned_at, ends_at, starter) values (w, 'timelord', public.rng_boss_hp('timelord', w), now(), now() + interval '7 days', st);   -- Nico 08.12.: one week to beat him
  rid := (select id from public.rng_raids where boss = 'timelord' order by id desc limit 1);
  update public.rng_prisms set raid_id = rid where raid_id is null;
end $$;
revoke all on function public.rng_tl_check() from public, anon, authenticated;

-- 09.12.: my parts the phone hasn't shown yet (they came at the end of their fight): id, colour, the boss that brings it
-- (b), its variant colour (v), giant spider (gi).
create or replace function public.rng_prism_mine(a uuid) returns json
  language sql stable security definer set search_path = public as $$
  select coalesce((select json_agg(json_build_object('id', p.id, 'c', p.color, 'b', r.boss, 'v', r.variant, 'gi', r.giant_at is not null) order by p.id)
                   from public.rng_prisms p left join public.rng_raids r on r.id = p.from_raid
                   where p.account_id = a and p.paid_at is null), '[]'::json) $$;
revoke all on function public.rng_prism_mine(uuid) from public, anon, authenticated;

-- The altar: the prisms on it (in colour order, with who found them), the colours ever found, how many are on it
-- (09.12.: + 'mine' = my parts the phone hasn't shown yet).
create or replace function public.rng_prism_info(a uuid) returns json
  language sql stable security definer set search_path = public as $$
  select json_build_object(
    'have', coalesce((select json_agg(json_build_object('c', p.color, 'by', ac.display, 'uid', p.account_id,
                        'ms', floor(extract(epoch from now() - p.at) * 1000)) order by array_position(array['red', 'orange', 'yellow', 'green', 'blue', 'violet', 'light', 'dark'], p.color))
                      from public.rng_prisms p left join public.rng_accounts ac on ac.id = p.account_id where p.raid_id is null), '[]'::json),
    'seen', coalesce((select json_agg(distinct color) from public.rng_prisms), '[]'::json),
    'n', (select count(*) from public.rng_prisms where raid_id is null),
    'mine', public.rng_prism_mine(a)) $$;
revoke all on function public.rng_prism_info(uuid) from public, anon, authenticated;

-- A part of the prism dropped on this phone (the phone decides the chance; only raid attacks on a boss variant). 09.12. (Nico):
-- it comes at the end of that fight, max 1 per player per fight: it waits in rng_prism_pend (the server takes it while the
-- variant fights or up to 10 min after: a retry). Parts on the altar + waiting ones ≥ 8 = full. p_req makes a retry safe.
-- p_raid = the fight it was rolled in (null = the one fighting now).
drop function if exists public.rng_prism_find(text, text);
create or replace function public.rng_prism_find(p_token text, p_req text, p_raid bigint default null) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  rid bigint;
begin
  if a is null then raise exception 'signed_out'; end if;
  perform pg_advisory_xact_lock(6662);
  if exists (select 1 from public.rng_prism_pend where req = p_req and account_id = a)
     or exists (select 1 from public.rng_prisms where req = p_req and account_id = a) then
    return json_build_object('ok', true, 'pend', true, 'again', true, 'prisms', public.rng_prism_info(a), 'raid', public.rng_raid_info(a));
  end if;
  rid := (select id from public.rng_raids where id = coalesce(p_raid, public.rng_raid_cur()) and variant is not null and boss <> 'timelord'
          and ((spawned_at is not null and coalesce(won_at, ends_at) > now() - interval '10 minutes') or fled_at > now() - interval '10 minutes'));
  if rid is null then return json_build_object('ok', false, 'nofight', true, 'prisms', public.rng_prism_info(a)); end if;
  if exists (select 1 from public.rng_prism_pend where account_id = a and raid_id = rid)
     or exists (select 1 from public.rng_prisms where account_id = a and from_raid = rid) then
    return json_build_object('ok', false, 'have', true, 'prisms', public.rng_prism_info(a));     -- max 1 per player per fight
  end if;
  if (select count(*) from public.rng_prisms where raid_id is null) + (select count(*) from public.rng_prism_pend) >= 8 then
    return json_build_object('ok', false, 'full', true, 'prisms', public.rng_prism_info(a));
  end if;
  insert into public.rng_prism_pend (account_id, raid_id, req) values (a, rid, p_req);
  return json_build_object('ok', true, 'pend', true, 'prisms', public.rng_prism_info(a), 'raid', public.rng_raid_info(a));
end $$;
revoke all on function public.rng_prism_find(text, text, bigint) from public;
grant execute on function public.rng_prism_find(text, text, bigint) to anon, authenticated;

-- 09.12.: the finder's phone showed a part that came at the end of its fight (its boss brought it) and pays the 500 prisms.
-- 'again' = it was marked before (the first answer got lost: the phone pays now).
create or replace function public.rng_prism_got(p_token text, p_id bigint) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  pid bigint;
  was timestamptz;
begin
  if a is null then raise exception 'signed_out'; end if;
  perform pg_advisory_xact_lock(6662);
  pid := (select id from public.rng_prisms where id = p_id and account_id = a);
  if pid is null then return json_build_object('ok', false); end if;
  was := (select paid_at from public.rng_prisms where id = pid);
  if was is null then update public.rng_prisms set paid_at = now() where id = pid; end if;
  return (select json_build_object('ok', true, 'again', was is not null, 'id', p.id, 'c', p.color, 'b', r.boss, 'v', r.variant, 'gi', r.giant_at is not null)
          from public.rng_prisms p left join public.rng_raids r on r.id = p.from_raid where p.id = pid);
end $$;
revoke all on function public.rng_prism_got(text, bigint) from public;
grant execute on function public.rng_prism_got(text, bigint) to anon, authenticated;

-- The newest raid as json (1.8: the Time Lord comes first; + variant, Paradox (chg, gc, gc_by / gc_uid / gc_ms / gc_dmg),
-- 'board' = the raid whose board the Raid tab shows (the newest summoned one this week, or the Time Lord), 'hunt' = the
-- weekly part hunt while the beaten Time Lord is still on screen, 'tlw' = Time Lord wins ever; 08.12. evening: first the
-- variant clocks + the Time Lord check; 'age_ms' = ms since the summon (the phone's variant clocks), 'sh' / 'sh_cap' = FROSTY's
-- shield, 'fled' = COWARDLY fled (its colour shows in the new hunt), 'rez' = UNDYING rose as UNDED).
create or replace function public.rng_raid_info(a uuid) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare rid bigint;
  w date := public.rng_wk();
  n numeric := floor(extract(epoch from now()) * 1000);
  hr bigint;
begin
  perform public.rng_tl_check();
  rid := public.rng_raid_cur();
  if rid is null then return null; end if;
  perform public.rng_var_tick(rid);
  if (select boss = 'timelord' from public.rng_raids where id = rid) then
    hr := (select id from public.rng_raids where wk = w and boss <> 'timelord' and spawned_at is null and won_at is null order by id desc limit 1);
  end if;
  return (select json_build_object(
    'id', r.id, 'boss', r.boss, 'hp', r.hp, 'dmg', r.dmg,
    'variant', case when r.spawned_at is not null or r.fled_at is not null then r.variant end,
    'age_ms', case when r.spawned_at is null then null else floor(extract(epoch from now() - r.spawned_at) * 1000) end,
    'sh', case when r.variant = 'blue' and r.spawned_at is not null then greatest(0, greatest(1, round(r.hp * 0.01)::int) - r.v_sh) end,
    'sh_cap', case when r.variant = 'blue' then greatest(1, round(r.hp * 0.01)::int) end,
    'fled', r.fled_at is not null,
    'rez', r.rez_at is not null,
    'parts', coalesce((select json_agg(p.part order by p.at) from public.rng_raid_parts p where p.raid_id = r.id), '[]'::json),
    'found', coalesce((select json_object_agg(p.part, json_build_object('by', ac.display, 'uid', p.account_id)) from public.rng_raid_parts p
                       left join public.rng_accounts ac on ac.id = p.account_id where p.raid_id = r.id), '{}'::json),
    'hunt', case when hr is null then null else json_build_object('id', hr,
              'parts', coalesce((select json_agg(p.part order by p.at) from public.rng_raid_parts p where p.raid_id = hr), '[]'::json),
              'found', coalesce((select json_object_agg(p.part, json_build_object('by', ac.display, 'uid', p.account_id)) from public.rng_raid_parts p
                                 left join public.rng_accounts ac on ac.id = p.account_id where p.raid_id = hr), '{}'::json)) end,
    'fight', r.spawned_at is not null and r.won_at is null and now() < r.ends_at,
    'spawned', case when r.spawned_at is null then null else floor(extract(epoch from r.spawned_at) * 1000) end,
    'ends', case when r.ends_at is null then null else floor(extract(epoch from r.ends_at) * 1000) end,
    'won', r.won_at is not null,
    'giant', r.giant_at is not null,
    'bro', case when r.boss = 'bling' then to_json(coalesce(r.bro, array[0, 0, 0])) else null end,
    'brk', case when r.brk_until > now() then r.brk_pct else 0 end,
    'brk_ms', case when r.brk_until > now() then ceil(extract(epoch from r.brk_until - now()) * 1000) else 0 end,
    'brks', coalesce((select json_agg(json_build_array((e->>'p')::int, ceil((e->>'u')::numeric - n), e->>'a'))
                      from jsonb_array_elements(r.brks) e where (e->>'u')::numeric > n), '[]'::json),
    'chg', case when r.boss = 'timelord' then r.chg else null end,
    'goon', case when r.boss = 'timelord' and r.g_at is not null and r.won_at is null then json_build_object(          -- 09.12. his goon
              'n', r.g_n, 'c', public.rng_tl_gcol(r.g_n), 'b', public.rng_tl_gboss(r.g_n),
              'ms', floor(extract(epoch from now() - r.g_at) * 1000), 'len', public.rng_tl_glen(r.g_z) * 1000,
              'hp', r.g_hp, 'dmg', r.g_dmg, 'sh', r.g_sh, 'rez', r.g_rez,
              'brk_ms', case when r.g_brk is null then null else floor(extract(epoch from now() - r.g_brk) * 1000) end) end,
    'gc', r.gc_n,
    'gc_by', (select display from public.rng_accounts where id = r.gc_by),
    'gc_uid', r.gc_by,
    'gc_ms', case when r.gc_at is null then null else floor(extract(epoch from now() - r.gc_at) * 1000) end,
    'gc_dmg', r.gc_dmg,
    'starter', (select display from public.rng_accounts where id = r.starter),
    'beaten', (select count(*) from public.rng_raids x where x.wk = w and x.won_at is not null and x.boss <> 'timelord'),
    'beaten_b', (select count(*) from public.rng_raids x where x.wk = w and x.won_at is not null and x.boss = 'bosco'),
    'beaten_s', (select count(*) from public.rng_raids x where x.wk = w and x.won_at is not null and x.boss = 'spider'),
    'beaten_l', (select count(*) from public.rng_raids x where x.wk = w and x.won_at is not null and x.boss = 'bling'),
    'tlw', (select count(*) from public.rng_raids x where x.boss = 'timelord' and x.won_at is not null),
    'board', (select x.id from public.rng_raids x where (x.spawned_at is not null or x.fled_at is not null)
                and (x.wk = w or (x.boss = 'timelord' and coalesce(x.won_at, x.ends_at) >= (w::timestamp at time zone 'Europe/Berlin')))
              order by coalesce(x.spawned_at, x.fled_at) desc limit 1),
    'next', public.rng_raid_next(w),
    'mine', (select json_build_object('rolls', f.rolls, 'dmg', f.dmg) from public.rng_raid_fighters f where f.raid_id = r.id and f.account_id = a),
    'prm', public.rng_prism_mine(a))                                                               -- 09.12.: my parts to show
    from public.rng_raids r where r.id = rid);
end $$;
revoke all on function public.rng_raid_info(uuid) from public, anon, authenticated;

-- 08.12. evening: no offering any more (the Time Lord comes by himself, rng_tl_check).
drop function if exists public.rng_prism_offer(text);

-- A part (Gibbler), treasure (Bosco), robot part (spider) or piece of bling (Bling Brothers) dropped on this phone. Nothing while
-- the Time Lord is here. The server starts the next weekly raid when the last one is beaten (1.8: a variant with 50 %, always
-- when the weekly boss before wasn't one; any of the 8 colours), picks one of the missing pieces (no duplicates) and summons
-- the boss with the last one (6 / 7 / 8 / 9 pieces). A COWARDLY boss that fled is hunted again the same way.
create or replace function public.rng_raid_part(p_token text, p_req text) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  w date := public.rng_wk();
  rid bigint;
  bs text;
  vr text;
  vp text[];
  pool text[];
  pt text;
  cnt int;
begin
  if a is null then raise exception 'signed_out'; end if;
  perform pg_advisory_xact_lock(6661);
  pt := (select part from public.rng_raid_parts where req = p_req and account_id = a limit 1);
  if pt is not null then
    return json_build_object('ok', true, 'part', pt, 'again', true, 'raid', public.rng_raid_info(a));
  end if;
  if exists (select 1 from public.rng_raids where boss = 'timelord' and spawned_at is not null and won_at is null and now() < ends_at) then
    return json_build_object('ok', false, 'raid', public.rng_raid_info(a));      -- the Time Lord is here
  end if;
  rid := (select id from public.rng_raids where wk = w and boss <> 'timelord' order by id desc limit 1);
  if rid is null or (select won_at is not null from public.rng_raids where id = rid) then
    bs := public.rng_raid_next(w);
    vr := null;
    vp := array['red', 'orange', 'yellow', 'green', 'blue', 'violet', 'light', 'dark'];
    if exists (select 1 from public.rng_raids where boss = bs and wk = w and won_at is not null)      -- Nico 09.12.: only on a rebeat
       and ((select variant is null from public.rng_raids where boss <> 'timelord' order by id desc limit 1) is not false or random() < 0.5) then
      vr := vp[1 + floor(random() * 8)::int];                                  -- the boss before wasn't a variant = always
    end if;
    insert into public.rng_raids (wk, boss, hp, variant) values (w, bs, public.rng_boss_hp(bs, w), vr);   -- trigger sets the same hp (+ bro for the brothers)
    rid := (select id from public.rng_raids where wk = w and boss <> 'timelord' order by id desc limit 1);
  end if;
  if (select spawned_at is not null from public.rng_raids where id = rid) then
    return json_build_object('ok', false, 'raid', public.rng_raid_info(a));      -- the boss is already here
  end if;
  bs := (select boss from public.rng_raids where id = rid);
  pool := case bs when 'bosco' then array['coin', 'dice', 'ring', 'bag', 'keys', 'joker', 'ticket']
                  when 'spider' then array['leg', 'bolt', 'gear', 'battery', 'disk', 'cord', 'eye', 'tape']
                  when 'bling' then array['chain', 'grill', 'shades', 'kicks', 'mic', 'boombox', 'diamond', 'watch', 'sign']
                  else array['fart', 'brain', 'beans', 'poop', 'tail', 'head'] end;
  pt := (select x from unnest(pool) x where x not in (select part from public.rng_raid_parts where raid_id = rid) order by random() limit 1);
  if pt is null then return json_build_object('ok', false, 'raid', public.rng_raid_info(a)); end if;
  insert into public.rng_raid_parts (raid_id, part, account_id, req) values (rid, pt, a, p_req);
  cnt := (select count(*) from public.rng_raid_parts where raid_id = rid);
  if cnt >= array_length(pool, 1) then
    update public.rng_raids set spawned_at = now(), starter = a,
      ends_at = ((w + 7)::timestamp at time zone 'Europe/Berlin') where id = rid;
  end if;
  return json_build_object('ok', true, 'part', pt, 'boss', bs, 'summoned', cnt >= array_length(pool, 1), 'raid', public.rng_raid_info(a));
end $$;
revoke all on function public.rng_raid_part(text, text) from public;
grant execute on function public.rng_raid_part(text, text) to anon, authenticated;

-- Raid attack (04.12. prestige speed; 1.8: the Time Lord counts as the raid that is on, whatever the week).
create or replace function public.rng_raid_roll(p_token text, p_ver int default null, p_rev int default null) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  sv jsonb;
  fr int; mr int; xp numeric; pr int; lv int;
  cd numeric;
  nxt timestamptz;
  k int;
  u numeric;
  e numeric;
  pi json;
begin
  if a is null then raise exception 'signed_out'; end if;
  if p_ver < (select min_ver from public.rng_meta) then raise exception 'update_required'; end if;
  sv := (select data from public.rng_saves where account_id = a);
  if p_rev < coalesce((sv ->> 'rev')::int, 0) then return json_build_object('ok', false, 'stale', true); end if;
  if not coalesce((select r.spawned_at is not null and r.won_at is null and now() < r.ends_at
                   from public.rng_raids r where r.id = public.rng_raid_cur()), false) then
    return json_build_object('ok', false, 'over', true, 'raid', public.rng_raid_info(a));
  end if;
  pi := public.rng_party_info(a);
  nxt := (select next_raid_at from public.rng_accounts where id = a);
  if nxt > now() then
    return json_build_object('ok', false, 'wait_ms', greatest(0, ceil(extract(epoch from nxt - now()) * 1000)), 'party', pi -> 'party', 'joined', pi -> 'joined');
  end if;
  fr := least(10, greatest(0, coalesce((sv -> 'up' ->> 'fr')::int, 0)));
  mr := least(15, greatest(0, coalesce((sv -> 'up' ->> 'mr')::int, 0)));
  cd := 10 - (array[0, 1, 1.5, 2, 2.5, 3.5, 4, 4.5, 5, 6, 7.5])[fr + 1];           -- Faster Rolls I–X
  xp := case when jsonb_typeof(sv -> 'xp') = 'number' then (sv ->> 'xp')::numeric else 0 end;
  pr := case when jsonb_typeof(sv -> 'pres') = 'number' then least(10, greatest(0, floor((sv ->> 'pres')::numeric)::int)) else 0 end;
  lv := (select count(*) from unnest(array[22100000, 118000000, 312000000, 333000000, 356000000, 380000000, 406000000, 433000000,
                                           463000000, 495000000, 529000000, 565000000, 604000000]) t where xp >= t);
  lv := (array[1, 50, 75, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100])[lv + 1];
  lv := least(lv, 90 + pr);
  if pr > 0 then lv := greatest(lv, 89 + pr); end if;
  cd := cd - 0.1 * least(10, greatest(0, lv - 89));
  if coalesce((select party_until > now() from public.rng_meta), false) then cd := cd / 2; end if;   -- Party Potion
  update public.rng_accounts set next_raid_at = now() + make_interval(secs => cd) where id = a and next_raid_at <= now();
  if not found then
    nxt := (select next_raid_at from public.rng_accounts where id = a);
    return json_build_object('ok', false, 'wait_ms', greatest(0, ceil(extract(epoch from nxt - now()) * 1000)), 'party', pi -> 'party', 'joined', pi -> 'joined');
  end if;
  u := random();
  e := (array[1, 1.1, 1.2, 1.3, 1.4, 1.5, 1.65, 1.8, 2, 2.25, 2.5, 2.75, 3, 3.33, 3.67, 4])[mr + 1];
  k := floor(e)::int + (u < e - floor(e))::int;
  return json_build_object('ok', true,
    'numbers', (select json_agg(floor(random() * 1000001)::int) from generate_series(1, k)),
    'wait_ms', ceil(cd * 1000), 'party', pi -> 'party', 'joined', pi -> 'joined');
end $$;
revoke all on function public.rng_raid_roll(text, int, int) from public;
grant execute on function public.rng_raid_roll(text, int, int) to anon, authenticated;

-- The phone scored a raid hit: damage (negative = heal) on the boss, the roll on the boss board. Clamp per boss
-- (05.12. crits: Gibbler ±2,000, Bosco ±12,000, spider / Bling Brothers / Time Lord ±4,000; 1.8: variants × 2, BERSERK × 3).
-- 1.8 The Time Lord: never below the age he is on, never past the last HP; a hit on the last HP only charges the Paradox (+1).
--   'zb' = this hit ended an age, 'shot' = the Paradox fired with it (its damage). 09.12. his goon: FROSTY's ice first ('ice'),
--   then its bar counts the hit too (heals fill it back); 'gbrk' = you broke it (EXPOSED), 'grez' = UNDYING rose, 'gfled' =
--   COWARDLY ran (the next goon comes now). Clamp × 2 while a goon stands or he is EXPOSED, × 3 for BERSERK.
-- 1.8 variants (08.12. evening): FROSTY's shield takes the damage first ('ice' = how much); COWARDLY stops at 50 % HP and flees
--   once (its parts are gone, the hunt starts again; 'fled'); UNDYING doesn't die the first time: UNDED with 25 % HP ('rez').
create or replace function public.rng_raid_hit(p_token text, p_raid bigint, p_n int, p_ep numeric, p_dmg int, p_bro int default null) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  bs text;
  vr text;
  lim int;
  d int;
  fin boolean := false;
  ko boolean := false;
  zb boolean := false;
  fl boolean := false;
  rz boolean := false;
  ice int := 0;
  shot int := 0;
  h int;
  b int[];
  k int;
  old int;
  cap int;
  nd int;
  ex int;
  gx int := 1;
  gcl text;
  gh int;
  gd int;
  gbk boolean := false;
  grz boolean := false;
  gfl boolean := false;
begin
  if a is null then raise exception 'signed_out'; end if;
  perform 1 from public.rng_raids where id = p_raid for update;
  if not coalesce((select spawned_at is not null and won_at is null and now() < ends_at from public.rng_raids where id = p_raid), false) then
    return json_build_object('ok', false, 'raid', public.rng_raid_info(a));
  end if;
  perform public.rng_var_tick(p_raid);                                       -- HEALTHY heals, FROSTY's shield refreezes
  bs := (select boss from public.rng_raids where id = p_raid);
  vr := (select variant from public.rng_raids where id = p_raid and boss <> 'timelord');
  h := (select hp from public.rng_raids where id = p_raid);
  if bs = 'timelord' then                                                    -- 09.12. his goon: BERSERK × 3, any goon or EXPOSED × 2
    gx := (select case when g_at is null then 1 when g_brk is not null then 2 when public.rng_tl_gcol(g_n) = 'red' then 3 else 2 end
           from public.rng_raids where id = p_raid);
  end if;
  lim := case bs when 'bosco' then 12000 when 'spider' then 4000 when 'bling' then 4000 when 'timelord' then 4000 else 2000 end
         * case when bs = 'timelord' then gx when vr = 'red' then 3 when vr is not null then 2 else 1 end;
  d := least(lim, greatest(-lim, coalesce(p_dmg, 0)));
  if vr = 'blue' and d > 0 then                                               -- FROSTY: the ice shield first
    ice := least(d, greatest(0, greatest(1, round(h * 0.01)::int) - (select v_sh from public.rng_raids where id = p_raid)));
    if ice > 0 then update public.rng_raids set v_sh = v_sh + ice where id = p_raid; d := d - ice; end if;
  end if;
  if bs = 'bling' then
    b := coalesce((select bro from public.rng_raids where id = p_raid), array[0, 0, 0]);
    k := p_bro;
    if k is null or k < 0 or k > 2 or b[k + 1] >= public.rng_bl_cap(h, k) then
      k := coalesce((select i from generate_series(0, 2) i where b[i + 1] < public.rng_bl_cap(h, i) order by i limit 1), 0);
    end if;
    cap := public.rng_bl_cap(h, k);
    old := b[k + 1];
    b[k + 1] := greatest(0, least(cap, old + d));
    nd := least(h, b[1] + b[2] + b[3]);
    if vr = 'violet' and (select fled_at is null from public.rng_raids where id = p_raid) and nd * 2 >= h then   -- COWARDLY: stops at 50 %
      ex := nd - h / 2; b[k + 1] := b[k + 1] - ex; d := d - ex; fl := true; nd := h / 2;
    end if;
    if vr = 'dark' and (select rez_at is null from public.rng_raids where id = p_raid) and nd >= h then          -- UNDYING: UNDED, 25 % HP
      b := array(select public.rng_bl_cap(h, i) - greatest(1, round(public.rng_bl_cap(h, i) * 0.25)::int) from generate_series(0, 2) i order by i);
      rz := true;
    end if;
    ko := not rz and old < cap and b[k + 1] >= cap;
    update public.rng_raids set bro = b, dmg = least(hp, b[1] + b[2] + b[3]) where id = p_raid;
  elsif bs = 'timelord' then
    old := (select dmg from public.rng_raids where id = p_raid);
    if old >= h - 1 then                                                    -- the last HP: immune, the attack charges the Paradox
      d := 0;
      update public.rng_raids set chg = least(100, chg + 1) where id = p_raid;
    else
      if (select g_at is not null and g_brk is null from public.rng_raids where id = p_raid) then   -- 09.12. a goon stands guard
        gcl := public.rng_tl_gcol((select g_n from public.rng_raids where id = p_raid));
        if d > 0 and (select g_sh from public.rng_raids where id = p_raid) > 0 then                -- FROSTY: the ice first
          ice := least(d, (select g_sh from public.rng_raids where id = p_raid));
          update public.rng_raids set g_sh = g_sh - ice where id = p_raid;
          d := d - ice;
        end if;
        gh := (select g_hp from public.rng_raids where id = p_raid);
        gd := greatest(0, least(gh, (select g_dmg from public.rng_raids where id = p_raid) + d));
        if gcl = 'violet' and gd * 2 >= gh then                                                   -- COWARDLY runs: the next goon now
          gfl := true;
          perform public.rng_tl_gnew(p_raid, (select g_n from public.rng_raids where id = p_raid) + 1, now(), public.rng_tl_seg(h, old));
        elsif gd >= gh and gcl = 'dark' and not (select g_rez from public.rng_raids where id = p_raid) then   -- UNDYING: once more, 25 %
          grz := true;
          update public.rng_raids set g_dmg = gh - greatest(1, round(gh * 0.25)::int), g_rez = true where id = p_raid;
        elsif gd >= gh then                                                                       -- broken: he is EXPOSED
          gbk := true;
          update public.rng_raids set g_dmg = gh, g_brk = now() where id = p_raid;
        else
          update public.rng_raids set g_dmg = gd where id = p_raid;
        end if;
        if d > 0 then d := round(d * 0.75)::int; end if;                                          -- Nico 09.12.: he takes 75 % while a goon stands
      end if;
      nd := greatest(public.rng_tl_floor(h, old), least(h - 1, old + d));
      d := nd - old;
      zb := public.rng_tl_seg(h, nd) > public.rng_tl_seg(h, old);
      update public.rng_raids set dmg = nd where id = p_raid;
    end if;
  else
    old := (select dmg from public.rng_raids where id = p_raid);
    nd := greatest(0, least(h, old + d));
    if vr = 'violet' and (select fled_at is null from public.rng_raids where id = p_raid) and nd * 2 >= h then
      nd := h / 2; d := nd - old; fl := true;
    end if;
    if vr = 'dark' and (select rez_at is null from public.rng_raids where id = p_raid) and nd >= h then
      nd := h - greatest(1, round(h * 0.25)::int); rz := true;
    end if;
    update public.rng_raids set dmg = nd where id = p_raid;
  end if;
  if rz then update public.rng_raids set rez_at = now() where id = p_raid; end if;
  if fl then                                                                  -- COWARDLY flees: find its parts again
    update public.rng_raids set fled_at = now(), spawned_at = null where id = p_raid;
    delete from public.rng_raid_parts where raid_id = p_raid;
  end if;
  if bs = 'spider' then
    update public.rng_raids set giant_at = now() where id = p_raid and giant_at is null and dmg * 5 >= hp * 4;   -- ≤ 20 % HP left
  end if;
  insert into public.rng_raid_fighters (raid_id, account_id, rolls, dmg, best_ep, best_n, best_at)
    values (p_raid, a, 1, d, p_ep, p_n, now())
    on conflict (raid_id, account_id) do update set rolls = rng_raid_fighters.rolls + 1, dmg = rng_raid_fighters.dmg + d,
      best_ep = greatest(rng_raid_fighters.best_ep, excluded.best_ep),
      best_n = case when excluded.best_ep > rng_raid_fighters.best_ep then excluded.best_n else rng_raid_fighters.best_n end,
      best_at = case when excluded.best_ep > rng_raid_fighters.best_ep then excluded.best_at else rng_raid_fighters.best_at end;
  if bs = 'timelord' then shot := public.rng_tl_fire(p_raid, a); end if;
  if (select dmg >= hp and won_at is null from public.rng_raids where id = p_raid) then
    update public.rng_raids set won_at = now(), final_by = a where id = p_raid;
  end if;
  fin := coalesce((select won_at is not null and final_by = a from public.rng_raids where id = p_raid), false);
  if (select count(*) < 25 or min(ep) < p_ep from (select ep from public.rng_raid_top where raid_id = p_raid order by ep desc limit 25) t) then
    insert into public.rng_raid_top (raid_id, account_id, n, ep) values (p_raid, a, p_n, p_ep);
    delete from public.rng_raid_top where raid_id = p_raid and id not in
      (select id from public.rng_raid_top where raid_id = p_raid order by ep desc, id limit 25);
  end if;
  return json_build_object('ok', true, 'final', fin, 'ko', ko, 'zb', zb, 'shot', shot, 'ice', ice, 'fled', fl, 'rez', rz,
                           'gbrk', gbk, 'grez', grz, 'gfled', gfl, 'raid', public.rng_raid_info(a));
end $$;
revoke all on function public.rng_raid_hit(text, bigint, int, numeric, int, int) from public;
grant execute on function public.rng_raid_hit(text, bigint, int, numeric, int, int) to anon, authenticated;

-- Raid loot (04.12. loot chance; 1.8: + 'variant' = it was a boss variant, for the achievement).
create or replace function public.rng_raid_loot(p_token text) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare a uuid := public.rng_session(p_token);
begin
  if a is null then raise exception 'signed_out'; end if;
  return coalesce((select json_agg(json_build_object('id', y.id, 'boss', y.boss, 'part', y.part, 'starter', y.starter,
                                                     'most', y.most, 'best', y.best, 'final', y.final, 'variant', y.variant) order by y.id) from (
    select x.id, x.boss, x.variant, x.starter, x.most, x.best, x.final,
      case when not x.lc then x.fought or x.starter
           else x.fought and (('x' || substr(md5(x.id::text || ':' || a::text || ':' || x.won_at::text), 1, 8))::bit(32)::bigint / 4294967296.0)
                < least(1.0, greatest(x.rolls / 50.0, x.dmg / greatest(1.0, 0.01 * x.hp))) end as part
    from (
      select r.id, r.boss, r.variant, r.hp, r.won_at, r.loot_chance as lc,
        f.account_id is not null as fought, coalesce(f.rolls, 0) as rolls, greatest(0, coalesce(f.dmg, 0)) as dmg,
        coalesce(r.starter = a, false) as starter,
        coalesce(a = (select g.account_id from public.rng_raid_fighters g where g.raid_id = r.id
                      order by case when r.loot_chance then g.dmg else g.rolls end desc,
                               case when r.loot_chance then g.rolls else g.dmg end desc limit 1), false) as most,
        coalesce(a = (select g.account_id from public.rng_raid_fighters g where g.raid_id = r.id order by g.best_ep desc, g.best_at limit 1), false) as best,
        coalesce(r.final_by = a, false) as final
      from public.rng_raids r
      left join public.rng_raid_fighters f on f.raid_id = r.id and f.account_id = a
      where r.won_at > now() - interval '14 days' and (r.starter = a or f.account_id is not null)) x) y
    where y.part or y.starter or y.most or y.best or y.final), '[]'::json);
end $$;
revoke all on function public.rng_raid_loot(text) from public;
grant execute on function public.rng_raid_loot(text) to anon, authenticated;

-- 1.8 The Time Lord's attacks: the phone's parry result. p_dmg = counter damage up to 400 (negative = a miss that rewound him,
-- 09.12. up to 1,000); p_chg = Paradox charge (0–3; 09.12.: −5 = a miss steals it from everyone, and his goon's bar is full again).
-- Not more often than every 0.7 s per player. Same age rules as rng_raid_hit.
create or replace function public.rng_raid_parry(p_token text, p_raid bigint, p_dmg int, p_chg int) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  h int;
  old int;
  nd int;
  d int := least(400, greatest(-1000, coalesce(p_dmg, 0)));
  c int := least(3, greatest(-5, coalesce(p_chg, 0)));
  zb boolean := false;
  shot int := 0;
  fin boolean := false;
begin
  if a is null then raise exception 'signed_out'; end if;
  perform 1 from public.rng_raids where id = p_raid for update;
  if not coalesce((select boss = 'timelord' and spawned_at is not null and won_at is null and now() < ends_at from public.rng_raids where id = p_raid), false) then
    return json_build_object('ok', false, 'raid', public.rng_raid_info(a));
  end if;
  if exists (select 1 from public.rng_raid_fighters where raid_id = p_raid and account_id = a and parry_at > now() - interval '700 milliseconds') then
    return json_build_object('ok', false, 'raid', public.rng_raid_info(a));
  end if;
  perform public.rng_var_tick(p_raid);                                       -- 09.12. his goons' clock
  h := (select hp from public.rng_raids where id = p_raid);
  old := (select dmg from public.rng_raids where id = p_raid);
  if old >= h - 1 then d := 0; end if;                                      -- the last HP: immune (and no rewinding)
  nd := greatest(public.rng_tl_floor(h, old), least(h - 1, old + d));
  d := nd - old;
  zb := public.rng_tl_seg(h, nd) > public.rng_tl_seg(h, old);
  update public.rng_raids set dmg = nd, chg = greatest(0, least(100, chg + c)) where id = p_raid;
  if c < 0 then update public.rng_raids set g_dmg = 0, g_sh = case when public.rng_tl_gcol(g_n) = 'blue' then greatest(1, g_hp / 4) else 0 end
    where id = p_raid and g_at is not null and g_brk is null; end if;   -- 09.12. a miss heals his goon (Frosty: its ice too)
  insert into public.rng_raid_fighters (raid_id, account_id, rolls, dmg, parry_at, parries)
    values (p_raid, a, 0, d, now(), case when c > 0 then 1 else 0 end)
    on conflict (raid_id, account_id) do update set dmg = rng_raid_fighters.dmg + excluded.dmg, parry_at = now(),
      parries = rng_raid_fighters.parries + excluded.parries;
  shot := public.rng_tl_fire(p_raid, a);
  fin := coalesce((select won_at is not null and final_by = a from public.rng_raids where id = p_raid), false);
  return json_build_object('ok', true, 'zb', zb, 'shot', shot, 'final', fin, 'raid', public.rng_raid_info(a));
end $$;
revoke all on function public.rng_raid_parry(text, bigint, int, int) from public;
grant execute on function public.rng_raid_parry(text, bigint, int, int) to anon, authenticated;

-- Check-in: + 'prisms' (the altar).
create or replace function public.rng_pulse(p_token text, p_here boolean default true, p_ev bigint default null, p_rx bigint default null) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare a uuid := public.rng_session(p_token); pi json;
begin
  if a is null then raise exception 'signed_out'; end if;
  update public.rng_accounts set last_seen = case when p_here then now() else null end where id = a;
  if not p_here then return '{}'::json; end if;
  pi := public.rng_party_info(a);
  return json_build_object(
    'rev', (select coalesce((data ->> 'rev')::int, 0) from public.rng_saves where account_id = a),
    'min_ver', (select min_ver from public.rng_meta where id),
    'online', coalesce((select json_agg(id) from public.rng_accounts where last_seen > now() - interval '100 seconds'), '[]'::json),
    'joined', (pi ->> 'joined')::boolean,
    'party', pi -> 'party',
    'preq', (select party_req from public.rng_meta where id and party_by = a),
    'areq', (select auto_req from public.rng_accounts where id = a),
    'evmax', (select coalesce(max(id), 0) from public.rng_events),
    'rxmax', (select coalesce(max(id), 0) from public.rng_reacts),
    'raid', public.rng_raid_info(a),
    'prisms', public.rng_prism_info(a),
    'ev', case when p_ev is null then '[]'::json else coalesce((select json_agg(x order by x.id) from (
        select e.id, e.account_id as uid, ac.display as by, e.n, e.ep, e.prism, e.trash
        from public.rng_events e join public.rng_accounts ac on ac.id = e.account_id
        where e.id > p_ev and e.account_id <> a and e.at > now() - interval '2 minutes'
        order by e.id limit 5) x), '[]'::json) end,
    'rx', case when p_rx is null then '[]'::json else coalesce((select json_agg(y order by y.id) from (
        select r.id, ac.display as by, r.kind, e.n
        from public.rng_reacts r join public.rng_events e on e.id = r.event_id join public.rng_accounts ac on ac.id = r.from_id
        where r.id > p_rx and e.account_id = a and r.at > now() - interval '10 minutes'
        order by r.id limit 10) y), '[]'::json) end);
end $$;
revoke all on function public.rng_pulse(text, boolean, bigint, bigint) from public;
grant execute on function public.rng_pulse(text, boolean, bigint, bigint) to anon, authenticated;

-- Reactions + taunts: + the Time Lord's three ("rx:tlstab", "rx:tlfridge", "rx:tldead"; Time Box loot).
alter table public.rng_reacts drop constraint if exists rng_reacts_kind_check;
alter table public.rng_reacts add constraint rng_reacts_kind_check check (kind in ('jerry', 'hampter', 'bobert', 'gibbler', 'bosco', 'spider', 'ded', 'shizzle', 'bling', 'booyah', 'tlstab', 'tlfridge', 'tldead'));
create or replace function public.rng_react(p_token text, p_event bigint, p_kind text default 'jerry') returns json
  language plpgsql security definer set search_path = public as $$
declare a uuid := public.rng_session(p_token); owner uuid;
begin
  if a is null then raise exception 'signed_out'; end if;
  owner := (select account_id from public.rng_events where id = p_event and at > now() - interval '10 minutes');
  if owner is null then return json_build_object('ok', false, 'error', 'old'); end if;
  if owner = a then return json_build_object('ok', false, 'error', 'own'); end if;
  if p_kind is null or p_kind not in ('jerry', 'hampter', 'bobert', 'gibbler', 'bosco', 'spider', 'ded', 'shizzle', 'bling', 'booyah', 'tlstab', 'tlfridge', 'tldead') then return json_build_object('ok', false, 'error', 'kind'); end if;
  if p_kind in ('gibbler', 'bosco', 'spider', 'shizzle', 'bling', 'booyah', 'tlstab', 'tlfridge', 'tldead') and not coalesce((select (data -> 'owned') ? ('rx:' || p_kind) from public.rng_saves where account_id = a), false) then
    return json_build_object('ok', false, 'error', 'kind');
  end if;
  insert into public.rng_reacts (event_id, from_id, kind) values (p_event, a, p_kind) on conflict (event_id, from_id) do nothing;
  return json_build_object('ok', true);
end $$;
revoke all on function public.rng_react(text, bigint, text) from public;
grant execute on function public.rng_react(text, bigint, text) to anon, authenticated;

create or replace function public.rng_taunt(p_token text, p_event bigint, p_kind text) returns json
  language plpgsql security definer set search_path = public as $$
declare a uuid := public.rng_session(p_token);
begin
  if a is null then raise exception 'signed_out'; end if;
  if not exists (select 1 from public.rng_events where id = p_event and account_id = a and not trash and at > now() - interval '2 minutes') then
    return json_build_object('ok', false, 'error', 'old');
  end if;
  if p_kind is null or p_kind not in ('jerry', 'hampter', 'bobert', 'gibbler', 'bosco', 'spider', 'ded', 'shizzle', 'bling', 'booyah', 'tlstab', 'tlfridge', 'tldead') then return json_build_object('ok', false, 'error', 'kind'); end if;
  if p_kind in ('gibbler', 'bosco', 'spider', 'shizzle', 'bling', 'booyah', 'tlstab', 'tlfridge', 'tldead') and not coalesce((select (data -> 'owned') ? ('rx:' || p_kind) from public.rng_saves where account_id = a), false) then
    return json_build_object('ok', false, 'error', 'kind');
  end if;
  insert into public.rng_taunts (event_id, kind) values (p_event, p_kind) on conflict (event_id) do nothing;
  return json_build_object('ok', true);
end $$;
revoke all on function public.rng_taunt(text, bigint, text) from public;
grant execute on function public.rng_taunt(text, bigint, text) to anon, authenticated;

-- 1.8 Faroozle's Minion (Time Box loot, Nico 09.12.): attacks the boss for you every 15 s for 30 min (120 attacks), also while the app is closed.
-- Like the Autoroller: the server remembers when it came and hands out the attacks that are due (rng_minion_claim) with their numbers (More Rolls
-- like rng_raid_roll) and times; the phone scores them and sends the hits (rng_raid_hit). Attacks from before the boss that fights now was summoned,
-- or with no boss fighting, are lost ('lost'). Its own clock: it never waits for your raid cooldown and doesn't change it.
alter table public.rng_accounts add column if not exists mn_start timestamptz;
alter table public.rng_accounts add column if not exists mn_until timestamptz;
alter table public.rng_accounts add column if not exists mn_done int not null default 0;
alter table public.rng_accounts add column if not exists mn_req text;

create or replace function public.rng_minion_start(p_token text, p_req text default null) returns json
  language plpgsql security definer set search_path = public as $$
declare a uuid := public.rng_session(p_token); r public.rng_accounts;
begin
  if a is null then raise exception 'signed_out'; end if;
  r := (select x from public.rng_accounts x where x.id = a);
  if p_req is not null and r.mn_req = p_req then                   -- asked again after a lost answer: it's already here
    return json_build_object('left_ms', greatest(0, ceil(extract(epoch from r.mn_until - now()) * 1000)));
  end if;
  if r.mn_until > now() then raise exception 'minion_running'; end if;
  if r.mn_start is not null and r.mn_done < 120 then raise exception 'minion_unclaimed'; end if;   -- collect the last one's attacks first
  update public.rng_accounts set mn_start = now(), mn_until = now() + interval '30 minutes', mn_done = 0, mn_req = p_req
   where id = a and (mn_until is null or mn_until <= now());          -- one step: two starts at once can't both get through
  if not found then raise exception 'minion_running'; end if;
  return json_build_object('left_ms', 1800000);
end $$;
revoke all on function public.rng_minion_start(text, text) from public;
grant execute on function public.rng_minion_start(text, text) to anon, authenticated;

create or replace function public.rng_minion_claim(p_token text) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  r public.rng_accounts;
  due int; lo int; lft bigint; rid bigint; t0 timestamptz; mr int; e numeric;
begin
  if a is null then raise exception 'signed_out'; end if;
  r := (select x from public.rng_accounts x where x.id = a);
  if r.mn_start is null then return json_build_object('hits', '[]'::json, 'lost', 0, 'left_ms', 0); end if;
  lft := greatest(0, ceil(extract(epoch from r.mn_until - now()) * 1000));
  due := least(120, floor(extract(epoch from now() - r.mn_start) / 15)::int);
  if due <= r.mn_done then return json_build_object('hits', '[]'::json, 'lost', 0, 'left_ms', lft); end if;
  update public.rng_accounts set mn_done = due where id = a and mn_done = r.mn_done;   -- two phones claiming at once: only one gets them
  if not found then return json_build_object('hits', '[]'::json, 'lost', 0, 'left_ms', lft); end if;
  perform public.rng_tl_check();                                     -- the boss that fights now (as rng_raid_info sees it)
  rid := public.rng_raid_cur();
  t0 := (select spawned_at from public.rng_raids where id = rid and spawned_at is not null and won_at is null and now() < ends_at);
  lo := case when t0 is null then due + 1
             else greatest(r.mn_done + 1, ceil(extract(epoch from t0 - r.mn_start) / 15)::int) end;
  mr := least(15, greatest(0, coalesce((select case when jsonb_typeof(data -> 'up' -> 'mr') = 'number' then (data -> 'up' ->> 'mr')::int end
                                        from public.rng_saves where account_id = a), 0)));
  e := (array[1, 1.1, 1.2, 1.3, 1.4, 1.5, 1.65, 1.8, 2, 2.25, 2.5, 2.75, 3, 3.33, 3.67, 4])[mr + 1];   -- More Rolls (like rng_raid_roll)
  return json_build_object('left_ms', lft, 'raid_id', case when t0 is null then null else rid end,
    'lost', least(due - r.mn_done, greatest(0, lo - r.mn_done - 1)),
    'hits', coalesce((select json_agg(json_build_object('nums', x.nums,
                       'at', to_char((r.mn_start + k * interval '15 seconds') at time zone 'Europe/Berlin', 'YYYY-MM-DD HH24:MI')) order by k)
                      from generate_series(lo, due) k
                      cross join lateral (select json_agg(floor(random() * 1000001)::int) nums
                                          from generate_series(1, floor(e)::int + (random() < e - floor(e) + 0 * k)::int)) x), '[]'::json),
    'raid', public.rng_raid_info(a));
end $$;
revoke all on function public.rng_minion_claim(text) from public;
grant execute on function public.rng_minion_claim(text) to anon, authenticated;

notify pgrst, 'reload schema';

-- Everyone needs 1.8.0 (older pages would show the Time Lord as a Gibbler and know nothing of prisms or variants).
update public.rng_meta set min_ver = greatest(min_ver, 10800) where id;

-- ===== 09.12.2026 hotfix: BERSERK (red variant / red goon) rolls take half the time, stacks with a party; 3 min between berserks. =====
-- Raid attack (09.12. hotfix: BERSERK = half roll time, 3 min wait + 1 min; 04.12. prestige speed; 1.8: the Time Lord counts as the raid that is on, whatever the week).
create or replace function public.rng_raid_roll(p_token text, p_ver int default null, p_rev int default null) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  sv jsonb;
  fr int; mr int; xp numeric; pr int; lv int;
  cd numeric;
  nxt timestamptz;
  k int;
  u numeric;
  e numeric;
  pi json;
begin
  if a is null then raise exception 'signed_out'; end if;
  if p_ver < (select min_ver from public.rng_meta) then raise exception 'update_required'; end if;
  sv := (select data from public.rng_saves where account_id = a);
  if p_rev < coalesce((sv ->> 'rev')::int, 0) then return json_build_object('ok', false, 'stale', true); end if;
  if not coalesce((select r.spawned_at is not null and r.won_at is null and now() < r.ends_at
                   from public.rng_raids r where r.id = public.rng_raid_cur()), false) then
    return json_build_object('ok', false, 'over', true, 'raid', public.rng_raid_info(a));
  end if;
  pi := public.rng_party_info(a);
  nxt := (select next_raid_at from public.rng_accounts where id = a);
  if nxt > now() then
    return json_build_object('ok', false, 'wait_ms', greatest(0, ceil(extract(epoch from nxt - now()) * 1000)), 'party', pi -> 'party', 'joined', pi -> 'joined');
  end if;
  fr := least(10, greatest(0, coalesce((sv -> 'up' ->> 'fr')::int, 0)));
  mr := least(15, greatest(0, coalesce((sv -> 'up' ->> 'mr')::int, 0)));
  cd := 10 - (array[0, 1, 1.5, 2, 2.5, 3.5, 4, 4.5, 5, 6, 7.5])[fr + 1];           -- Faster Rolls I–X
  xp := case when jsonb_typeof(sv -> 'xp') = 'number' then (sv ->> 'xp')::numeric else 0 end;
  pr := case when jsonb_typeof(sv -> 'pres') = 'number' then least(10, greatest(0, floor((sv ->> 'pres')::numeric)::int)) else 0 end;
  lv := (select count(*) from unnest(array[22100000, 118000000, 312000000, 333000000, 356000000, 380000000, 406000000, 433000000,
                                           463000000, 495000000, 529000000, 565000000, 604000000]) t where xp >= t);
  lv := (array[1, 50, 75, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100])[lv + 1];
  lv := least(lv, 90 + pr);
  if pr > 0 then lv := greatest(lv, 89 + pr); end if;
  cd := cd - 0.1 * least(10, greatest(0, lv - 89));
  if coalesce((select party_until > now() from public.rng_meta), false) then cd := cd / 2; end if;   -- Party Potion
  if coalesce((select case when r.boss = 'timelord' then r.g_at is not null and r.g_brk is null and public.rng_tl_gcol(r.g_n) = 'red'
                            else r.variant = 'red' and now() - r.spawned_at >= interval '4 min'
                                 and mod(extract(epoch from now() - r.spawned_at)::numeric, 240) < 60 end
                 from public.rng_raids r where r.id = public.rng_raid_cur()), false) then
    cd := cd / 2;                                                                -- 09.12. hotfix: BERSERK halves it too (stacks with a party)
  end if;
  update public.rng_accounts set next_raid_at = now() + make_interval(secs => cd) where id = a and next_raid_at <= now();
  if not found then
    nxt := (select next_raid_at from public.rng_accounts where id = a);
    return json_build_object('ok', false, 'wait_ms', greatest(0, ceil(extract(epoch from nxt - now()) * 1000)), 'party', pi -> 'party', 'joined', pi -> 'joined');
  end if;
  u := random();
  e := (array[1, 1.1, 1.2, 1.3, 1.4, 1.5, 1.65, 1.8, 2, 2.25, 2.5, 2.75, 3, 3.33, 3.67, 4])[mr + 1];
  k := floor(e)::int + (u < e - floor(e))::int;
  return json_build_object('ok', true,
    'numbers', (select json_agg(floor(random() * 1000001)::int) from generate_series(1, k)),
    'wait_ms', ceil(cd * 1000), 'party', pi -> 'party', 'joined', pi -> 'joined');
end $$;
revoke all on function public.rng_raid_roll(text, int, int) from public;
grant execute on function public.rng_raid_roll(text, int, int) to anon, authenticated;

-- RNGdle Pocket 10.12.2026 (owner SQL, run live 10.12.): hidden players (rng_hide) — 0 raid damage, off every board / roll message / taunt;
-- the owner (whatmoe) still gets them, marked hidn (Settings > Show hidden players). Hide: insert into public.rng_hide (account_id) …; unhide: delete the row.
-- 2. The list
create table if not exists public.rng_hide (account_id uuid primary key references public.rng_accounts(id) on delete cascade, at timestamptz not null default now());
alter table public.rng_hide enable row level security;
revoke all on public.rng_hide from anon, authenticated;

create or replace function public.rng_hidden(p uuid) returns boolean
  language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.rng_hide h where h.account_id = p) $$;
revoke all on function public.rng_hidden(uuid) from public, anon, authenticated;

-- 3. Raids: every hit of a hidden player fails on the server (0 damage, no raid board, no loot)
create or replace function public.rng_hide_chk() returns trigger
  language plpgsql security definer set search_path = public as $$
begin
  if public.rng_hidden(new.account_id) then raise exception 'hidden'; end if;
  return new;
end $$;
drop trigger if exists rng_hide_fi on public.rng_raid_fighters;
create trigger rng_hide_fi before insert or update on public.rng_raid_fighters for each row execute function public.rng_hide_chk();

-- 4. Boards, ranks, roll messages, taunts
create or replace function public.rng_board(p_token text) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  me uuid := public.rng_session(p_token);
  today date := (now() at time zone 'Europe/Berlin')::date;
  champ uuid;
  streak int := 0;
  d date;
begin
  if me is null then raise exception 'signed_out'; end if;
  champ := (select account_id from public.rng_daily where day = today - 1 and not public.rng_hidden(account_id)
             order by best_ep desc, reached_at asc limit 1);          -- a tie goes to whoever got there first
  if champ is not null then
    d := today - 1;
    loop
      exit when (select account_id from public.rng_daily where day = d and not public.rng_hidden(account_id)
                  order by best_ep desc, reached_at asc limit 1) is distinct from champ;
      streak := streak + 1;
      d := d - 1;
      exit when streak >= 3650;
    end loop;
  end if;
  return coalesce((
    select json_agg(json_build_object('id', b.account_id, 'username', a.display, 'data', b.data,
                                      'crown', b.account_id = champ,
                                      'crowns', case when b.account_id = champ then streak else 0 end,
                                      'online', coalesce(a.last_seen > now() - interval '100 seconds', false),
                                      'month_daily', coalesce(m.total, 0), 'month_days', coalesce(m.days, 0)))
      from public.rng_board b
      join public.rng_accounts a on a.id = b.account_id
      left join (select account_id, sum(best_ep) as total, count(*) as days
                   from public.rng_daily
                  where day between date_trunc('month', today)::date and today
                  group by account_id) m on m.account_id = b.account_id
      where b.account_id = me or not public.rng_hidden(b.account_id)), '[]'::json);
end $$;

create or replace function public.rng_rank(p_token text, p_ep bigint) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  dk text := to_char(now() at time zone 'Europe/Berlin', 'YYYY-MM-DD');
  mk text := to_char(now() at time zone 'Europe/Berlin', 'YYYY-MM');
  r_all int; r_month int; r_day int;
begin
  if public.rng_session(p_token) is null then raise exception 'signed_out'; end if;
  r_all := (select 1 + count(*)
    from public.rng_board b,
         jsonb_array_elements(case when jsonb_typeof(b.data -> 'top_all') = 'array' then b.data -> 'top_all'
                                   else jsonb_build_array(jsonb_build_object('ep', b.data -> 'best_ep')) end) e
   where (e ->> 'ep')::bigint >= p_ep and not public.rng_hidden(b.account_id));
  r_month := (select 1 + count(*)
    from public.rng_board b,
         jsonb_array_elements(case when jsonb_typeof(b.data -> 'month' -> 'top') = 'array' then b.data -> 'month' -> 'top'
                                   else jsonb_build_array(jsonb_build_object('ep', b.data -> 'month' -> 'best_ep')) end) e
   where not public.rng_hidden(b.account_id) and b.data -> 'month' ->> 'key' = mk and (e ->> 'ep')::bigint >= p_ep);
  r_day := (select 1 + count(*)
    from public.rng_board b,
         jsonb_array_elements(case when jsonb_typeof(b.data -> 'day' -> 'top') = 'array' then b.data -> 'day' -> 'top'
                                   else jsonb_build_array(jsonb_build_object('ep', b.data -> 'day' -> 'best_ep')) end) e
   where not public.rng_hidden(b.account_id) and b.data -> 'day' ->> 'key' = dk and (e ->> 'ep')::bigint >= p_ep);
  return json_build_object('all', r_all, 'month', r_month, 'day', r_day);
end $$;

create or replace function public.rng_raid_board(p_token text, p_raid bigint) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare a uuid := public.rng_session(p_token);
begin
  if a is null then raise exception 'signed_out'; end if;
  return json_build_object(
    'top', coalesce((select json_agg(json_build_object('uid', t.account_id, 'by', ac.display, 'n', t.n, 'ep', t.ep) order by t.ep desc, t.id)
                     from public.rng_raid_top t join public.rng_accounts ac on ac.id = t.account_id where t.raid_id = p_raid and not public.rng_hidden(t.account_id)), '[]'::json),
    'fighters', coalesce((select json_agg(json_build_object('uid', f.account_id, 'by', ac.display, 'rolls', f.rolls, 'dmg', f.dmg) order by f.dmg desc)
                     from public.rng_raid_fighters f join public.rng_accounts ac on ac.id = f.account_id where f.raid_id = p_raid and not public.rng_hidden(f.account_id)), '[]'::json));
end $$;

create or replace function public.rng_news(p_token text, p_ev bigint default null, p_rx bigint default null, p_tt bigint default null) returns json
  language plpgsql security definer set search_path = public as $$
declare a uuid := public.rng_session(p_token);
begin
  if a is null then raise exception 'signed_out'; end if;
  return json_build_object(
    'evmax', (select coalesce(max(id), 0) from public.rng_events),
    'rxmax', (select coalesce(max(id), 0) from public.rng_reacts),
    'ttmax', (select coalesce(max(id), 0) from public.rng_taunts),
    'bloff', (select json_build_object('id', r.id, 'k', r.bl_off_k, 'age', (extract(epoch from now() - r.bl_off_at) * 1000)::bigint)
              from public.rng_raids r where r.bl_off_at > now() - interval '5 minutes' and r.won_at is null order by r.id desc limit 1),
    'ev', case when p_ev is null then '[]'::json else coalesce((select json_agg(x order by x.id) from (
        select e.id, e.account_id as uid, ac.display as by, e.n, e.ep, e.prism, e.trash, t.kind as tt
        from public.rng_events e join public.rng_accounts ac on ac.id = e.account_id left join public.rng_taunts t on t.event_id = e.id
        where e.id > p_ev and e.account_id <> a and not public.rng_hidden(e.account_id) and e.at > now() - interval '2 minutes'
        order by e.id limit 5) x), '[]'::json) end,
    'rx', case when p_rx is null then '[]'::json else coalesce((select json_agg(y order by y.id) from (
        select r.id, ac.display as by, r.kind, e.n
        from public.rng_reacts r join public.rng_events e on e.id = r.event_id join public.rng_accounts ac on ac.id = r.from_id
        where r.id > p_rx and e.account_id = a and r.at > now() - interval '10 minutes'
        order by r.id limit 10) y), '[]'::json) end,
    'tt', case when p_tt is null then '[]'::json else coalesce((select json_agg(z order by z.id) from (
        select t.id, t.kind, e.id as ev, e.account_id as uid, ac.display as by, e.n, e.ep, e.prism
        from public.rng_taunts t join public.rng_events e on e.id = t.event_id join public.rng_accounts ac on ac.id = e.account_id
        where t.id > p_tt and e.account_id <> a and not public.rng_hidden(e.account_id) and t.at > now() - interval '2 minutes'
        order by t.id limit 5) z), '[]'::json) end);
end $$;

create or replace function public.rng_is_owner(p uuid) returns boolean
  language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.rng_accounts a where a.id = p and lower(a.username) = 'whatmoe') $$;
revoke all on function public.rng_is_owner(uuid) from public, anon, authenticated;

create or replace function public.rng_board(p_token text) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  me uuid := public.rng_session(p_token);
  ow boolean := public.rng_is_owner(me);
  today date := (now() at time zone 'Europe/Berlin')::date;
  champ uuid;
  streak int := 0;
  d date;
begin
  if me is null then raise exception 'signed_out'; end if;
  champ := (select account_id from public.rng_daily where day = today - 1 and not public.rng_hidden(account_id)
             order by best_ep desc, reached_at asc limit 1);          -- a tie goes to whoever got there first
  if champ is not null then
    d := today - 1;
    loop
      exit when (select account_id from public.rng_daily where day = d and not public.rng_hidden(account_id)
                  order by best_ep desc, reached_at asc limit 1) is distinct from champ;
      streak := streak + 1;
      d := d - 1;
      exit when streak >= 3650;
    end loop;
  end if;
  return coalesce((
    select json_agg(json_build_object('id', b.account_id, 'username', a.display, 'data', b.data,
                                      'crown', b.account_id = champ,
                                      'crowns', case when b.account_id = champ then streak else 0 end,
                                      'online', coalesce(a.last_seen > now() - interval '100 seconds', false),
                                      'month_daily', coalesce(m.total, 0), 'month_days', coalesce(m.days, 0),
                                      'hidn', b.account_id <> me and public.rng_hidden(b.account_id)))
      from public.rng_board b
      join public.rng_accounts a on a.id = b.account_id
      left join (select account_id, sum(best_ep) as total, count(*) as days
                   from public.rng_daily
                  where day between date_trunc('month', today)::date and today
                  group by account_id) m on m.account_id = b.account_id
      where b.account_id = me or ow or not public.rng_hidden(b.account_id)), '[]'::json);
end $$;

create or replace function public.rng_raid_board(p_token text, p_raid bigint) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare a uuid := public.rng_session(p_token); ow boolean := public.rng_is_owner(a);
begin
  if a is null then raise exception 'signed_out'; end if;
  return json_build_object(
    'top', coalesce((select json_agg(json_build_object('uid', t.account_id, 'by', ac.display, 'n', t.n, 'ep', t.ep, 'hidn', public.rng_hidden(t.account_id)) order by t.ep desc, t.id)
                     from public.rng_raid_top t join public.rng_accounts ac on ac.id = t.account_id where t.raid_id = p_raid and (ow or not public.rng_hidden(t.account_id))), '[]'::json),
    'fighters', coalesce((select json_agg(json_build_object('uid', f.account_id, 'by', ac.display, 'rolls', f.rolls, 'dmg', f.dmg, 'hidn', public.rng_hidden(f.account_id)) order by f.dmg desc)
                     from public.rng_raid_fighters f join public.rng_accounts ac on ac.id = f.account_id where f.raid_id = p_raid and (ow or not public.rng_hidden(f.account_id))), '[]'::json));
end $$;

create or replace function public.rng_news(p_token text, p_ev bigint default null, p_rx bigint default null, p_tt bigint default null) returns json
  language plpgsql security definer set search_path = public as $$
declare a uuid := public.rng_session(p_token); ow boolean := public.rng_is_owner(a);
begin
  if a is null then raise exception 'signed_out'; end if;
  return json_build_object(
    'evmax', (select coalesce(max(id), 0) from public.rng_events),
    'rxmax', (select coalesce(max(id), 0) from public.rng_reacts),
    'ttmax', (select coalesce(max(id), 0) from public.rng_taunts),
    'bloff', (select json_build_object('id', r.id, 'k', r.bl_off_k, 'age', (extract(epoch from now() - r.bl_off_at) * 1000)::bigint)
              from public.rng_raids r where r.bl_off_at > now() - interval '5 minutes' and r.won_at is null order by r.id desc limit 1),
    'ev', case when p_ev is null then '[]'::json else coalesce((select json_agg(x order by x.id) from (
        select e.id, e.account_id as uid, ac.display as by, e.n, e.ep, e.prism, e.trash, t.kind as tt, public.rng_hidden(e.account_id) as hidn
        from public.rng_events e join public.rng_accounts ac on ac.id = e.account_id left join public.rng_taunts t on t.event_id = e.id
        where e.id > p_ev and e.account_id <> a and (ow or not public.rng_hidden(e.account_id)) and e.at > now() - interval '2 minutes'
        order by e.id limit 5) x), '[]'::json) end,
    'rx', case when p_rx is null then '[]'::json else coalesce((select json_agg(y order by y.id) from (
        select r.id, ac.display as by, r.kind, e.n
        from public.rng_reacts r join public.rng_events e on e.id = r.event_id join public.rng_accounts ac on ac.id = r.from_id
        where r.id > p_rx and e.account_id = a and r.at > now() - interval '10 minutes'
        order by r.id limit 10) y), '[]'::json) end,
    'tt', case when p_tt is null then '[]'::json else coalesce((select json_agg(z order by z.id) from (
        select t.id, t.kind, e.id as ev, e.account_id as uid, ac.display as by, e.n, e.ep, e.prism, public.rng_hidden(e.account_id) as hidn
        from public.rng_taunts t join public.rng_events e on e.id = t.event_id join public.rng_accounts ac on ac.id = e.account_id
        where t.id > p_tt and e.account_id <> a and (ow or not public.rng_hidden(e.account_id)) and t.at > now() - interval '2 minutes'
        order by t.id limit 5) z), '[]'::json) end);
end $$;

notify pgrst, 'reload schema';

-- 10.12.2026 UNDYING: every Bling Brother rises on his own (once, 25 % of his bar) when knocked out.
-- Paste the whole file into the SQL Editor; safe to run twice.
alter table public.rng_raids add column if not exists bro_rez int not null default 0;          -- UNDYING Bling Brothers: who rose (bits 1 / 2 / 4)

-- The newest raid as json (1.8: the Time Lord comes first; + variant, Paradox (chg, gc, gc_by / gc_uid / gc_ms / gc_dmg),
-- 'board' = the raid whose board the Raid tab shows (the newest summoned one this week, or the Time Lord), 'hunt' = the
-- weekly part hunt while the beaten Time Lord is still on screen, 'tlw' = Time Lord wins ever; 08.12. evening: first the
-- variant clocks + the Time Lord check; 'age_ms' = ms since the summon (the phone's variant clocks), 'sh' / 'sh_cap' = FROSTY's
-- shield, 'fled' = COWARDLY fled (its colour shows in the new hunt), 'rez' = UNDYING rose as UNDED;
-- 10.12.: 'bror' = which Bling Brothers rose, bits 1 / 2 / 4).
create or replace function public.rng_raid_info(a uuid) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare rid bigint;
  w date := public.rng_wk();
  n numeric := floor(extract(epoch from now()) * 1000);
  hr bigint;
begin
  perform public.rng_tl_check();
  rid := public.rng_raid_cur();
  if rid is null then return null; end if;
  perform public.rng_var_tick(rid);
  if (select boss = 'timelord' from public.rng_raids where id = rid) then
    hr := (select id from public.rng_raids where wk = w and boss <> 'timelord' and spawned_at is null and won_at is null order by id desc limit 1);
  end if;
  return (select json_build_object(
    'id', r.id, 'boss', r.boss, 'hp', r.hp, 'dmg', r.dmg,
    'variant', case when r.spawned_at is not null or r.fled_at is not null then r.variant end,
    'age_ms', case when r.spawned_at is null then null else floor(extract(epoch from now() - r.spawned_at) * 1000) end,
    'sh', case when r.variant = 'blue' and r.spawned_at is not null then greatest(0, greatest(1, round(r.hp * 0.01)::int) - r.v_sh) end,
    'sh_cap', case when r.variant = 'blue' then greatest(1, round(r.hp * 0.01)::int) end,
    'fled', r.fled_at is not null,
    'rez', r.rez_at is not null,
    'bror', case when r.boss = 'bling' then r.bro_rez else null end,                          -- 10.12. UNDYING: brothers who rose (bits)
    'parts', coalesce((select json_agg(p.part order by p.at) from public.rng_raid_parts p where p.raid_id = r.id), '[]'::json),
    'found', coalesce((select json_object_agg(p.part, json_build_object('by', ac.display, 'uid', p.account_id)) from public.rng_raid_parts p
                       left join public.rng_accounts ac on ac.id = p.account_id where p.raid_id = r.id), '{}'::json),
    'hunt', case when hr is null then null else json_build_object('id', hr,
              'parts', coalesce((select json_agg(p.part order by p.at) from public.rng_raid_parts p where p.raid_id = hr), '[]'::json),
              'found', coalesce((select json_object_agg(p.part, json_build_object('by', ac.display, 'uid', p.account_id)) from public.rng_raid_parts p
                                 left join public.rng_accounts ac on ac.id = p.account_id where p.raid_id = hr), '{}'::json)) end,
    'fight', r.spawned_at is not null and r.won_at is null and now() < r.ends_at,
    'spawned', case when r.spawned_at is null then null else floor(extract(epoch from r.spawned_at) * 1000) end,
    'ends', case when r.ends_at is null then null else floor(extract(epoch from r.ends_at) * 1000) end,
    'won', r.won_at is not null,
    'giant', r.giant_at is not null,
    'bro', case when r.boss = 'bling' then to_json(coalesce(r.bro, array[0, 0, 0])) else null end,
    'brk', case when r.brk_until > now() then r.brk_pct else 0 end,
    'brk_ms', case when r.brk_until > now() then ceil(extract(epoch from r.brk_until - now()) * 1000) else 0 end,
    'brks', coalesce((select json_agg(json_build_array((e->>'p')::int, ceil((e->>'u')::numeric - n), e->>'a'))
                      from jsonb_array_elements(r.brks) e where (e->>'u')::numeric > n), '[]'::json),
    'chg', case when r.boss = 'timelord' then r.chg else null end,
    'goon', case when r.boss = 'timelord' and r.g_at is not null and r.won_at is null then json_build_object(          -- 09.12. his goon
              'n', r.g_n, 'c', public.rng_tl_gcol(r.g_n), 'b', public.rng_tl_gboss(r.g_n),
              'ms', floor(extract(epoch from now() - r.g_at) * 1000), 'len', public.rng_tl_glen(r.g_z) * 1000,
              'hp', r.g_hp, 'dmg', r.g_dmg, 'sh', r.g_sh, 'rez', r.g_rez,
              'brk_ms', case when r.g_brk is null then null else floor(extract(epoch from now() - r.g_brk) * 1000) end) end,
    'gc', r.gc_n,
    'gc_by', (select display from public.rng_accounts where id = r.gc_by),
    'gc_uid', r.gc_by,
    'gc_ms', case when r.gc_at is null then null else floor(extract(epoch from now() - r.gc_at) * 1000) end,
    'gc_dmg', r.gc_dmg,
    'starter', (select display from public.rng_accounts where id = r.starter),
    'beaten', (select count(*) from public.rng_raids x where x.wk = w and x.won_at is not null and x.boss <> 'timelord'),
    'beaten_b', (select count(*) from public.rng_raids x where x.wk = w and x.won_at is not null and x.boss = 'bosco'),
    'beaten_s', (select count(*) from public.rng_raids x where x.wk = w and x.won_at is not null and x.boss = 'spider'),
    'beaten_l', (select count(*) from public.rng_raids x where x.wk = w and x.won_at is not null and x.boss = 'bling'),
    'tlw', (select count(*) from public.rng_raids x where x.boss = 'timelord' and x.won_at is not null),
    'board', (select x.id from public.rng_raids x where (x.spawned_at is not null or x.fled_at is not null)
                and (x.wk = w or (x.boss = 'timelord' and coalesce(x.won_at, x.ends_at) >= (w::timestamp at time zone 'Europe/Berlin')))
              order by coalesce(x.spawned_at, x.fled_at) desc limit 1),
    'next', public.rng_raid_next(w),
    'mine', (select json_build_object('rolls', f.rolls, 'dmg', f.dmg) from public.rng_raid_fighters f where f.raid_id = r.id and f.account_id = a),
    'prm', public.rng_prism_mine(a))                                                               -- 09.12.: my parts to show
    from public.rng_raids r where r.id = rid);
end $$;
revoke all on function public.rng_raid_info(uuid) from public, anon, authenticated;

-- The phone scored a raid hit: damage (negative = heal) on the boss, the roll on the boss board. Clamp per boss
-- (05.12. crits: Gibbler ±2,000, Bosco ±12,000, spider / Bling Brothers / Time Lord ±4,000; 1.8: variants × 2, BERSERK × 3).
-- 1.8 The Time Lord: never below the age he is on, never past the last HP; a hit on the last HP only charges the Paradox (+1).
--   'zb' = this hit ended an age, 'shot' = the Paradox fired with it (its damage). 09.12. his goon: FROSTY's ice first ('ice'),
--   then its bar counts the hit too (heals fill it back); 'gbrk' = you broke it (EXPOSED), 'grez' = UNDYING rose, 'gfled' =
--   COWARDLY ran (the next goon comes now). Clamp × 2 while a goon stands or he is EXPOSED, × 3 for BERSERK.
-- 1.8 variants (08.12. evening): FROSTY's shield takes the damage first ('ice' = how much); COWARDLY stops at 50 % HP and flees
--   once (its parts are gone, the hunt starts again; 'fled'); UNDYING doesn't die the first time: UNDED with 25 % HP ('rez');
--   10.12.: the Bling Brothers rise one by one (each once, 25 % of his own bar; bro_rez bits).
create or replace function public.rng_raid_hit(p_token text, p_raid bigint, p_n int, p_ep numeric, p_dmg int, p_bro int default null) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  bs text;
  vr text;
  lim int;
  d int;
  fin boolean := false;
  ko boolean := false;
  zb boolean := false;
  fl boolean := false;
  rz boolean := false;
  ice int := 0;
  shot int := 0;
  h int;
  b int[];
  k int;
  old int;
  cap int;
  nd int;
  ex int;
  gx int := 1;
  gcl text;
  gh int;
  gd int;
  gbk boolean := false;
  grz boolean := false;
  gfl boolean := false;
begin
  if a is null then raise exception 'signed_out'; end if;
  perform 1 from public.rng_raids where id = p_raid for update;
  if not coalesce((select spawned_at is not null and won_at is null and now() < ends_at from public.rng_raids where id = p_raid), false) then
    return json_build_object('ok', false, 'raid', public.rng_raid_info(a));
  end if;
  perform public.rng_var_tick(p_raid);                                       -- HEALTHY heals, FROSTY's shield refreezes
  bs := (select boss from public.rng_raids where id = p_raid);
  vr := (select variant from public.rng_raids where id = p_raid and boss <> 'timelord');
  h := (select hp from public.rng_raids where id = p_raid);
  if bs = 'timelord' then                                                    -- 09.12. his goon: BERSERK × 3, any goon or EXPOSED × 2
    gx := (select case when g_at is null then 1 when g_brk is not null then 2 when public.rng_tl_gcol(g_n) = 'red' then 3 else 2 end
           from public.rng_raids where id = p_raid);
  end if;
  lim := case bs when 'bosco' then 12000 when 'spider' then 4000 when 'bling' then 4000 when 'timelord' then 4000 else 2000 end
         * case when bs = 'timelord' then gx when vr = 'red' then 3 when vr is not null then 2 else 1 end;
  d := least(lim, greatest(-lim, coalesce(p_dmg, 0)));
  if vr = 'blue' and d > 0 then                                               -- FROSTY: the ice shield first
    ice := least(d, greatest(0, greatest(1, round(h * 0.01)::int) - (select v_sh from public.rng_raids where id = p_raid)));
    if ice > 0 then update public.rng_raids set v_sh = v_sh + ice where id = p_raid; d := d - ice; end if;
  end if;
  if bs = 'bling' then
    b := coalesce((select bro from public.rng_raids where id = p_raid), array[0, 0, 0]);
    k := p_bro;
    if k is null or k < 0 or k > 2 or b[k + 1] >= public.rng_bl_cap(h, k) then
      k := coalesce((select i from generate_series(0, 2) i where b[i + 1] < public.rng_bl_cap(h, i) order by i limit 1), 0);
    end if;
    cap := public.rng_bl_cap(h, k);
    old := b[k + 1];
    b[k + 1] := greatest(0, least(cap, old + d));
    nd := least(h, b[1] + b[2] + b[3]);
    if vr = 'violet' and (select fled_at is null from public.rng_raids where id = p_raid) and nd * 2 >= h then   -- COWARDLY: stops at 50 %
      ex := nd - h / 2; b[k + 1] := b[k + 1] - ex; d := d - ex; fl := true; nd := h / 2;
    end if;
    if vr = 'dark' and old < cap and b[k + 1] >= cap
       and (select bro_rez & (1 << k) = 0 from public.rng_raids where id = p_raid) then                        -- 10.12. UNDYING: each brother rises once, 25 % of his bar
      b[k + 1] := cap - greatest(1, round(cap * 0.25)::int);
      nd := least(h, b[1] + b[2] + b[3]);
      update public.rng_raids set bro_rez = bro_rez | (1 << k) where id = p_raid;
      rz := true;
    end if;
    ko := not rz and old < cap and b[k + 1] >= cap;
    update public.rng_raids set bro = b, dmg = least(hp, b[1] + b[2] + b[3]) where id = p_raid;
  elsif bs = 'timelord' then
    old := (select dmg from public.rng_raids where id = p_raid);
    if old >= h - 1 then                                                    -- the last HP: immune, the attack charges the Paradox
      d := 0;
      update public.rng_raids set chg = least(100, chg + 1) where id = p_raid;
    else
      if (select g_at is not null and g_brk is null from public.rng_raids where id = p_raid) then   -- 09.12. a goon stands guard
        gcl := public.rng_tl_gcol((select g_n from public.rng_raids where id = p_raid));
        if d > 0 and (select g_sh from public.rng_raids where id = p_raid) > 0 then                -- FROSTY: the ice first
          ice := least(d, (select g_sh from public.rng_raids where id = p_raid));
          update public.rng_raids set g_sh = g_sh - ice where id = p_raid;
          d := d - ice;
        end if;
        gh := (select g_hp from public.rng_raids where id = p_raid);
        gd := greatest(0, least(gh, (select g_dmg from public.rng_raids where id = p_raid) + d));
        if gcl = 'violet' and gd * 2 >= gh then                                                   -- COWARDLY runs: the next goon now
          gfl := true;
          perform public.rng_tl_gnew(p_raid, (select g_n from public.rng_raids where id = p_raid) + 1, now(), public.rng_tl_seg(h, old));
        elsif gd >= gh and gcl = 'dark' and not (select g_rez from public.rng_raids where id = p_raid) then   -- UNDYING: once more, 25 %
          grz := true;
          update public.rng_raids set g_dmg = gh - greatest(1, round(gh * 0.25)::int), g_rez = true where id = p_raid;
        elsif gd >= gh then                                                                       -- broken: he is EXPOSED
          gbk := true;
          update public.rng_raids set g_dmg = gh, g_brk = now() where id = p_raid;
        else
          update public.rng_raids set g_dmg = gd where id = p_raid;
        end if;
        if d > 0 then d := round(d * 0.75)::int; end if;                                          -- Nico 09.12.: he takes 75 % while a goon stands
      end if;
      nd := greatest(public.rng_tl_floor(h, old), least(h - 1, old + d));
      d := nd - old;
      zb := public.rng_tl_seg(h, nd) > public.rng_tl_seg(h, old);
      update public.rng_raids set dmg = nd where id = p_raid;
    end if;
  else
    old := (select dmg from public.rng_raids where id = p_raid);
    nd := greatest(0, least(h, old + d));
    if vr = 'violet' and (select fled_at is null from public.rng_raids where id = p_raid) and nd * 2 >= h then
      nd := h / 2; d := nd - old; fl := true;
    end if;
    if vr = 'dark' and (select rez_at is null from public.rng_raids where id = p_raid) and nd >= h then
      nd := h - greatest(1, round(h * 0.25)::int); rz := true;
    end if;
    update public.rng_raids set dmg = nd where id = p_raid;
  end if;
  if rz then update public.rng_raids set rez_at = coalesce(rez_at, now()) where id = p_raid; end if;   -- 10.12.: the first rise
  if fl then                                                                  -- COWARDLY flees: find its parts again
    update public.rng_raids set fled_at = now(), spawned_at = null where id = p_raid;
    delete from public.rng_raid_parts where raid_id = p_raid;
  end if;
  if bs = 'spider' then
    update public.rng_raids set giant_at = now() where id = p_raid and giant_at is null and dmg * 5 >= hp * 4;   -- ≤ 20 % HP left
  end if;
  insert into public.rng_raid_fighters (raid_id, account_id, rolls, dmg, best_ep, best_n, best_at)
    values (p_raid, a, 1, d, p_ep, p_n, now())
    on conflict (raid_id, account_id) do update set rolls = rng_raid_fighters.rolls + 1, dmg = rng_raid_fighters.dmg + d,
      best_ep = greatest(rng_raid_fighters.best_ep, excluded.best_ep),
      best_n = case when excluded.best_ep > rng_raid_fighters.best_ep then excluded.best_n else rng_raid_fighters.best_n end,
      best_at = case when excluded.best_ep > rng_raid_fighters.best_ep then excluded.best_at else rng_raid_fighters.best_at end;
  if bs = 'timelord' then shot := public.rng_tl_fire(p_raid, a); end if;
  if (select dmg >= hp and won_at is null from public.rng_raids where id = p_raid) then
    update public.rng_raids set won_at = now(), final_by = a where id = p_raid;
  end if;
  fin := coalesce((select won_at is not null and final_by = a from public.rng_raids where id = p_raid), false);
  if (select count(*) < 25 or min(ep) < p_ep from (select ep from public.rng_raid_top where raid_id = p_raid order by ep desc limit 25) t) then
    insert into public.rng_raid_top (raid_id, account_id, n, ep) values (p_raid, a, p_n, p_ep);
    delete from public.rng_raid_top where raid_id = p_raid and id not in
      (select id from public.rng_raid_top where raid_id = p_raid order by ep desc, id limit 25);
  end if;
  return json_build_object('ok', true, 'final', fin, 'ko', ko, 'zb', zb, 'shot', shot, 'ice', ice, 'fled', fl, 'rez', rz,
                           'gbrk', gbk, 'grez', grz, 'gfled', gfl, 'raid', public.rng_raid_info(a));
end $$;
revoke all on function public.rng_raid_hit(text, bigint, int, numeric, int, int) from public;
grant execute on function public.rng_raid_hit(text, bigint, int, numeric, int, int) to anon, authenticated;


-- 1.8.1 (16.12. + 23.12.2026, Nico). 100 MILLION: a raid roll over 100,000,000 EP takes 25 % (flat, nothing on top).
-- Gibbler + 666: heals 25 % · Bling: knocks out the brother in front · Time Lord: 10 % of one age.
-- 23.12.: the Time Lord has more armor in ages 2 + 3 (rng_raid_hit).
-- The server remembers which of its own raid / minion numbers qualify (rng_accounts.big_n) and only then lets the hit through uncapped.
-- Safe to run twice.
alter table public.rng_accounts add column if not exists big_n int[] not null default '{}';

-- the 49 numbers over 100M EP on any day + today's / yesterday's TODAY_EXACT (DMM) and TODAY_YEAR_EXACT (DMMYY), Berlin time
create or replace function public.rng_big_n(n int) returns boolean language sql stable as $$
  select n = any(array[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 21, 42, 66, 67, 69, 86, 101, 187, 365, 404, 420, 505, 666, 777, 815, 911, 1337, 1984, 7734, 8888, 10001, 17776, 80085, 86400, 91021, 127001, 192168, 212121, 255255, 365365, 420420, 424242, 505505, 666666, 676767, 696969, 777777, 911911, 1000000])
      or exists (select 1 from (select ((now() at time zone 'Europe/Berlin')::date - g) d from generate_series(0, 1) g) x
                 where n = extract(day from d)::int * 100 + extract(month from d)::int
                    or n = (extract(day from d)::int::text || to_char(d, 'MMYY'))::int) $$;
revoke all on function public.rng_big_n(int) from public, anon, authenticated;

-- remember the qualifying numbers this player was given (last 20)
create or replace function public.rng_big_add(a uuid, nums int[]) returns void language plpgsql security definer set search_path = public, extensions as $$
declare q int[] := array(select x from unnest(nums) x where public.rng_big_n(x));
begin
  if cardinality(q) = 0 then return; end if;
  update public.rng_accounts set big_n = (big_n || q)[greatest(1, cardinality(big_n || q) - 19):] where id = a;
end $$;
revoke all on function public.rng_big_add(uuid, int[]) from public, anon, authenticated;

create or replace function public.rng_raid_roll(p_token text, p_ver int default null, p_rev int default null) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  sv jsonb;
  fr int; mr int; xp numeric; pr int; lv int;
  cd numeric;
  nxt timestamptz;
  k int;
  u numeric;
  e numeric;
  nums int[];
  pi json;
begin
  if a is null then raise exception 'signed_out'; end if;
  if p_ver < (select min_ver from public.rng_meta) then raise exception 'update_required'; end if;
  sv := (select data from public.rng_saves where account_id = a);
  if p_rev < coalesce((sv ->> 'rev')::int, 0) then return json_build_object('ok', false, 'stale', true); end if;
  if not coalesce((select r.spawned_at is not null and r.won_at is null and now() < r.ends_at
                   from public.rng_raids r where r.id = public.rng_raid_cur()), false) then
    return json_build_object('ok', false, 'over', true, 'raid', public.rng_raid_info(a));
  end if;
  pi := public.rng_party_info(a);
  nxt := (select next_raid_at from public.rng_accounts where id = a);
  if nxt > now() then
    return json_build_object('ok', false, 'wait_ms', greatest(0, ceil(extract(epoch from nxt - now()) * 1000)), 'party', pi -> 'party', 'joined', pi -> 'joined');
  end if;
  fr := least(10, greatest(0, coalesce((sv -> 'up' ->> 'fr')::int, 0)));
  mr := least(15, greatest(0, coalesce((sv -> 'up' ->> 'mr')::int, 0)));
  cd := 10 - (array[0, 1, 1.5, 2, 2.5, 3.5, 4, 4.5, 5, 6, 7.5])[fr + 1];           -- Faster Rolls I–X
  xp := case when jsonb_typeof(sv -> 'xp') = 'number' then (sv ->> 'xp')::numeric else 0 end;
  pr := case when jsonb_typeof(sv -> 'pres') = 'number' then least(10, greatest(0, floor((sv ->> 'pres')::numeric)::int)) else 0 end;
  lv := (select count(*) from unnest(array[22100000, 118000000, 312000000, 333000000, 356000000, 380000000, 406000000, 433000000,
                                           463000000, 495000000, 529000000, 565000000, 604000000]) t where xp >= t);
  lv := (array[1, 50, 75, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100])[lv + 1];
  lv := least(lv, 90 + pr);
  if pr > 0 then lv := greatest(lv, 89 + pr); end if;
  cd := cd - 0.1 * least(10, greatest(0, lv - 89));
  if coalesce((select party_until > now() from public.rng_meta), false) then cd := cd / 2; end if;   -- Party Potion
  if coalesce((select case when r.boss = 'timelord' then r.g_at is not null and r.g_brk is null and public.rng_tl_gcol(r.g_n) = 'red'
                            else r.variant = 'red' and now() - r.spawned_at >= interval '4 min'
                                 and mod(extract(epoch from now() - r.spawned_at)::numeric, 240) < 60 end
                 from public.rng_raids r where r.id = public.rng_raid_cur()), false) then
    cd := cd / 2;                                                                -- 09.12. hotfix: BERSERK halves it too (stacks with a party)
  end if;
  update public.rng_accounts set next_raid_at = now() + make_interval(secs => cd) where id = a and next_raid_at <= now();
  if not found then
    nxt := (select next_raid_at from public.rng_accounts where id = a);
    return json_build_object('ok', false, 'wait_ms', greatest(0, ceil(extract(epoch from nxt - now()) * 1000)), 'party', pi -> 'party', 'joined', pi -> 'joined');
  end if;
  u := random();
  e := (array[1, 1.1, 1.2, 1.3, 1.4, 1.5, 1.65, 1.8, 2, 2.25, 2.5, 2.75, 3, 3.33, 3.67, 4])[mr + 1];
  k := floor(e)::int + (u < e - floor(e))::int;
  nums := array(select floor(random() * 1000001)::int from generate_series(1, k));
  perform public.rng_big_add(a, nums);                                          -- 16.12. 100 MILLION
  return json_build_object('ok', true,
    'numbers', to_json(nums),
    'wait_ms', ceil(cd * 1000), 'party', pi -> 'party', 'joined', pi -> 'joined');
end $$;
revoke all on function public.rng_raid_roll(text, int, int) from public;
grant execute on function public.rng_raid_roll(text, int, int) to anon, authenticated;

create or replace function public.rng_minion_claim(p_token text) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  r public.rng_accounts;
  hj json;
  due int; lo int; lft bigint; rid bigint; t0 timestamptz; mr int; e numeric;
begin
  if a is null then raise exception 'signed_out'; end if;
  r := (select x from public.rng_accounts x where x.id = a);
  if r.mn_start is null then return json_build_object('hits', '[]'::json, 'lost', 0, 'left_ms', 0); end if;
  lft := greatest(0, ceil(extract(epoch from r.mn_until - now()) * 1000));
  due := least(120, floor(extract(epoch from now() - r.mn_start) / 15)::int);
  if due <= r.mn_done then return json_build_object('hits', '[]'::json, 'lost', 0, 'left_ms', lft); end if;
  update public.rng_accounts set mn_done = due where id = a and mn_done = r.mn_done;   -- two phones claiming at once: only one gets them
  if not found then return json_build_object('hits', '[]'::json, 'lost', 0, 'left_ms', lft); end if;
  perform public.rng_tl_check();                                     -- the boss that fights now (as rng_raid_info sees it)
  rid := public.rng_raid_cur();
  t0 := (select spawned_at from public.rng_raids where id = rid and spawned_at is not null and won_at is null and now() < ends_at);
  lo := case when t0 is null then due + 1
             else greatest(r.mn_done + 1, ceil(extract(epoch from t0 - r.mn_start) / 15)::int) end;
  mr := least(15, greatest(0, coalesce((select case when jsonb_typeof(data -> 'up' -> 'mr') = 'number' then (data -> 'up' ->> 'mr')::int end
                                        from public.rng_saves where account_id = a), 0)));
  e := (array[1, 1.1, 1.2, 1.3, 1.4, 1.5, 1.65, 1.8, 2, 2.25, 2.5, 2.75, 3, 3.33, 3.67, 4])[mr + 1];   -- More Rolls (like rng_raid_roll)
  hj := coalesce((select json_agg(json_build_object('nums', x.nums,
                       'at', to_char((r.mn_start + k * interval '15 seconds') at time zone 'Europe/Berlin', 'YYYY-MM-DD HH24:MI')) order by k)
                      from generate_series(lo, due) k
                      cross join lateral (select json_agg(floor(random() * 1000001)::int) nums
                                          from generate_series(1, floor(e)::int + (random() < e - floor(e) + 0 * k)::int)) x), '[]'::json);
  if t0 is not null then                                                          -- 16.12. 100 MILLION
    perform public.rng_big_add(a, array(select x::int from json_array_elements(hj) h, json_array_elements_text(h -> 'nums') x));
  end if;
  return json_build_object('left_ms', lft, 'raid_id', case when t0 is null then null else rid end,
    'lost', least(due - r.mn_done, greatest(0, lo - r.mn_done - 1)),
    'hits', hj,
    'raid', public.rng_raid_info(a));
end $$;
revoke all on function public.rng_minion_claim(text) from public;
grant execute on function public.rng_minion_claim(text) to anon, authenticated;

create or replace function public.rng_raid_hit(p_token text, p_raid bigint, p_n int, p_ep numeric, p_dmg int, p_bro int default null) returns json
  language plpgsql security definer set search_path = public, extensions as $$
declare
  a uuid := public.rng_session(p_token);
  bs text;
  vr text;
  lim int;
  d int;
  fin boolean := false;
  ko boolean := false;
  zb boolean := false;
  fl boolean := false;
  rz boolean := false;
  ice int := 0;
  shot int := 0;
  h int;
  b int[];
  k int;
  old int;
  cap int;
  nd int;
  ex int;
  gx int := 1;
  gcl text;
  gh int;
  gd int;
  gbk boolean := false;
  grz boolean := false;
  gfl boolean := false;
  bg boolean := false;
  q int;
  bi int;
begin
  if a is null then raise exception 'signed_out'; end if;
  perform 1 from public.rng_raids where id = p_raid for update;
  if not coalesce((select spawned_at is not null and won_at is null and now() < ends_at from public.rng_raids where id = p_raid), false) then
    return json_build_object('ok', false, 'raid', public.rng_raid_info(a));
  end if;
  perform public.rng_var_tick(p_raid);                                       -- HEALTHY heals, FROSTY's shield refreezes
  bs := (select boss from public.rng_raids where id = p_raid);
  vr := (select variant from public.rng_raids where id = p_raid and boss <> 'timelord');
  h := (select hp from public.rng_raids where id = p_raid);
  if bs = 'timelord' then                                                    -- 09.12. his goon: BERSERK × 3, any goon or EXPOSED × 2
    gx := (select case when g_at is null then 1 when g_brk is not null then 2 when public.rng_tl_gcol(g_n) = 'red' then 3 else 2 end
           from public.rng_raids where id = p_raid);
  end if;
  lim := case bs when 'bosco' then 12000 when 'spider' then 4000 when 'bling' then 4000 when 'timelord' then 4000 else 2000 end
         * case when bs = 'timelord' then gx when vr = 'red' then 3 when vr is not null then 2 else 1 end;
  d := least(lim, greatest(-lim, coalesce(p_dmg, 0)));
  if public.rng_big_n(p_n) then                                               -- 16.12. 100 MILLION: only numbers this server gave out, each once
    bi := (select min(i) from unnest((select big_n from public.rng_accounts where id = a)) with ordinality u(x, i) where x = p_n);
    if bi is not null then
      bg := true;
      update public.rng_accounts set big_n = big_n[:bi - 1] || big_n[bi + 1:] where id = a;
    end if;
  end if;
  if vr = 'blue' and d > 0 and not bg then                                               -- FROSTY: the ice shield first
    ice := least(d, greatest(0, greatest(1, round(h * 0.01)::int) - (select v_sh from public.rng_raids where id = p_raid)));
    if ice > 0 then update public.rng_raids set v_sh = v_sh + ice where id = p_raid; d := d - ice; end if;
  end if;
  if bs = 'bling' then
    b := coalesce((select bro from public.rng_raids where id = p_raid), array[0, 0, 0]);
    k := p_bro;
    if k is null or k < 0 or k > 2 or b[k + 1] >= public.rng_bl_cap(h, k) then
      k := coalesce((select i from generate_series(0, 2) i where b[i + 1] < public.rng_bl_cap(h, i) order by i limit 1), 0);
    end if;
    cap := public.rng_bl_cap(h, k);
    old := b[k + 1];
    if bg then d := cap - old; end if;                                       -- 100 MILLION: the brother in front is out
    b[k + 1] := greatest(0, least(cap, old + d));
    nd := least(h, b[1] + b[2] + b[3]);
    if vr = 'violet' and (select fled_at is null from public.rng_raids where id = p_raid) and nd * 2 >= h then   -- COWARDLY: stops at 50 %
      ex := nd - h / 2; b[k + 1] := b[k + 1] - ex; d := d - ex; fl := true; nd := h / 2;
    end if;
    if vr = 'dark' and old < cap and b[k + 1] >= cap
       and (select bro_rez & (1 << k) = 0 from public.rng_raids where id = p_raid) then                        -- 10.12. UNDYING: each brother rises once, 25 % of his bar
      b[k + 1] := cap - greatest(1, round(cap * 0.25)::int);
      nd := least(h, b[1] + b[2] + b[3]);
      update public.rng_raids set bro_rez = bro_rez | (1 << k) where id = p_raid;
      rz := true;
    end if;
    ko := not rz and old < cap and b[k + 1] >= cap;
    update public.rng_raids set bro = b, dmg = least(hp, b[1] + b[2] + b[3]) where id = p_raid;
  elsif bs = 'timelord' then
    old := (select dmg from public.rng_raids where id = p_raid);
    if old >= h - 1 then                                                    -- the last HP: immune, the attack charges the Paradox
      d := 0;
      update public.rng_raids set chg = least(100, chg + 1) where id = p_raid;
    else
      if bg then d := greatest(1, round((h - 1) / 3.0 * 0.1)::int); end if;   -- 100 MILLION: 10 % of one age, past his goon
      if not bg and (select g_at is not null and g_brk is null from public.rng_raids where id = p_raid) then   -- 09.12. a goon stands guard
        gcl := public.rng_tl_gcol((select g_n from public.rng_raids where id = p_raid));
        if d > 0 and (select g_sh from public.rng_raids where id = p_raid) > 0 then                -- FROSTY: the ice first
          ice := least(d, (select g_sh from public.rng_raids where id = p_raid));
          update public.rng_raids set g_sh = g_sh - ice where id = p_raid;
          d := d - ice;
        end if;
        gh := (select g_hp from public.rng_raids where id = p_raid);
        gd := greatest(0, least(gh, (select g_dmg from public.rng_raids where id = p_raid) + d));
        if gcl = 'violet' and gd * 2 >= gh then                                                   -- COWARDLY runs: the next goon now
          gfl := true;
          perform public.rng_tl_gnew(p_raid, (select g_n from public.rng_raids where id = p_raid) + 1, now(), public.rng_tl_seg(h, old));
        elsif gd >= gh and gcl = 'dark' and not (select g_rez from public.rng_raids where id = p_raid) then   -- UNDYING: once more, 25 %
          grz := true;
          update public.rng_raids set g_dmg = gh - greatest(1, round(gh * 0.25)::int), g_rez = true where id = p_raid;
        elsif gd >= gh then                                                                       -- broken: he is EXPOSED
          gbk := true;
          update public.rng_raids set g_dmg = gh, g_brk = now() where id = p_raid;
        else
          update public.rng_raids set g_dmg = gd where id = p_raid;
        end if;
        if d > 0 then d := round(d * (array[0.75, 0.6, 0.5])[least(3, public.rng_tl_seg(h, old) + 1)])::int; end if;   -- while a goon stands he takes 75 % (09.12.), 60 % / 50 % in ages 2 + 3 (Nico 23.12.)
      end if;
      nd := greatest(public.rng_tl_floor(h, old), least(h - 1, old + d));
      d := nd - old;
      zb := public.rng_tl_seg(h, nd) > public.rng_tl_seg(h, old);
      update public.rng_raids set dmg = nd where id = p_raid;
    end if;
  else
    old := (select dmg from public.rng_raids where id = p_raid);
    if bg then                                                               -- 100 MILLION: 25 % (the Gibbler + 666: heals 25 %)
      q := greatest(1, round(h * 0.25)::int);
      d := case when bs = 'gibbler' and p_n::text like '%666%' then -q else q end;
    end if;
    nd := greatest(0, least(h, old + d));
    if bg then d := nd - old; end if;
    if vr = 'violet' and (select fled_at is null from public.rng_raids where id = p_raid) and nd * 2 >= h then
      nd := h / 2; d := nd - old; fl := true;
    end if;
    if vr = 'dark' and (select rez_at is null from public.rng_raids where id = p_raid) and nd >= h then
      nd := h - greatest(1, round(h * 0.25)::int); rz := true;
    end if;
    update public.rng_raids set dmg = nd where id = p_raid;
  end if;
  if rz then update public.rng_raids set rez_at = coalesce(rez_at, now()) where id = p_raid; end if;   -- 10.12.: the first rise
  if fl then                                                                  -- COWARDLY flees: find its parts again
    update public.rng_raids set fled_at = now(), spawned_at = null where id = p_raid;
    delete from public.rng_raid_parts where raid_id = p_raid;
  end if;
  if bs = 'spider' then
    update public.rng_raids set giant_at = now() where id = p_raid and giant_at is null and dmg * 5 >= hp * 4;   -- ≤ 20 % HP left
  end if;
  insert into public.rng_raid_fighters (raid_id, account_id, rolls, dmg, best_ep, best_n, best_at)
    values (p_raid, a, 1, d, p_ep, p_n, now())
    on conflict (raid_id, account_id) do update set rolls = rng_raid_fighters.rolls + 1, dmg = rng_raid_fighters.dmg + d,
      best_ep = greatest(rng_raid_fighters.best_ep, excluded.best_ep),
      best_n = case when excluded.best_ep > rng_raid_fighters.best_ep then excluded.best_n else rng_raid_fighters.best_n end,
      best_at = case when excluded.best_ep > rng_raid_fighters.best_ep then excluded.best_at else rng_raid_fighters.best_at end;
  if bs = 'timelord' then shot := public.rng_tl_fire(p_raid, a); end if;
  if (select dmg >= hp and won_at is null from public.rng_raids where id = p_raid) then
    update public.rng_raids set won_at = now(), final_by = a where id = p_raid;
  end if;
  fin := coalesce((select won_at is not null and final_by = a from public.rng_raids where id = p_raid), false);
  if (select count(*) < 25 or min(ep) < p_ep from (select ep from public.rng_raid_top where raid_id = p_raid order by ep desc limit 25) t) then
    insert into public.rng_raid_top (raid_id, account_id, n, ep) values (p_raid, a, p_n, p_ep);
    delete from public.rng_raid_top where raid_id = p_raid and id not in
      (select id from public.rng_raid_top where raid_id = p_raid order by ep desc, id limit 25);
  end if;
  return json_build_object('ok', true, 'final', fin, 'ko', ko, 'zb', zb, 'shot', shot, 'ice', ice, 'fled', fl, 'rez', rz,
                           'gbrk', gbk, 'grez', grz, 'gfled', gfl, 'big', bg, 'raid', public.rng_raid_info(a));
end $$;
revoke all on function public.rng_raid_hit(text, bigint, int, numeric, int, int) from public;
grant execute on function public.rng_raid_hit(text, bigint, int, numeric, int, int) to anon, authenticated;
