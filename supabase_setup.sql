-- =====================================================================
-- #deeplearning – Supabase Setup (Informatik Klasse 10)
-- "Wir sind das Tiefe Neuronale Netz"
-- =====================================================================
-- Ausführung:
-- 1. Neues Supabase-Projekt anlegen (https://supabase.com)
-- 2. SQL Editor öffnen -> gesamten Inhalt dieser Datei einfügen -> Run
-- 3. Project Settings -> API -> "Project URL" und "anon public key"
--    in index.html ganz oben im CONFIG-Block eintragen.
--
-- Sicherheitskonzept:
-- - Alle Tabellen sind über RLS für den direkten anon-Zugriff gesperrt.
-- - Alle Schüler- und Lehrkraft-Aktionen laufen ausschließlich über
--   SECURITY-DEFINER-RPC-Funktionen (/rest/v1/rpc/...).
-- - Dadurch bleibt die Informationsbarriere zwischen Schicht 1, 2 und 3
--   auch auf API-Ebene garantiert erhalten (niemand kann in DevTools
--   Originalbild, Label oder fremde Namen vor der Auflösung abfragen).
-- - Die Lehrkraft-PIN wird mit bcrypt (pgcrypto) gehasht gespeichert.
-- - Teilnehmer-Sessions werden mit einem zufälligen Token (SHA-256)
--   abgesichert.
-- =====================================================================

create extension if not exists pgcrypto with schema extensions;

-- ---------------------------------------------------------------------
-- 1. Tabellen
-- ---------------------------------------------------------------------

create table if not exists public.rooms (
  id uuid primary key default gen_random_uuid(),
  code text not null unique check (code ~ '^[A-Z0-9_-]{3,16}$'),
  teacher_pin_hash text not null,
  phase text not null default 'lobby'
    check (phase in ('lobby', 'layer1', 'layer2', 'layer3', 'reveal')),
  round_number integer not null default 0 check (round_number >= 0),
  image_set text not null default 'standard'
    check (image_set in ('standard', 'tricky')),
  mode text not null default 'training'
    check (mode in ('inference', 'training')),
  auto_advance boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists idx_rooms_created_at
  on public.rooms (created_at);

create table if not exists public.participants (
  id uuid primary key default gen_random_uuid(),
  room_id uuid not null references public.rooms(id) on delete cascade,
  nickname text not null check (char_length(trim(nickname)) between 1 and 32),
  session_token_hash text not null,
  last_seen_at timestamptz not null default now(),
  created_at timestamptz not null default now()
);

create unique index if not exists idx_participants_room_nickname_ci
  on public.participants (room_id, lower(nickname));

create index if not exists idx_participants_room
  on public.participants (room_id);

create table if not exists public.pipelines (
  id uuid primary key default gen_random_uuid(),
  room_id uuid not null references public.rooms(id) on delete cascade,
  round_number integer not null check (round_number >= 1),
  image_key text not null check (image_key in (
    'cat_std', 'dog_std', 'car_std', 'cat_front', 'van_std',
    'husky_tricky', 'cat_box_tricky', 'cat_comic_tricky'
  )),
  true_label text not null check (true_label in ('cat', 'dog', 'car')),

  layer1_participant_id uuid not null references public.participants(id) on delete cascade,
  layer1_sketch text,
  layer1_mode text check (layer1_mode in ('canvas', 'grid')),
  layer1_submitted_at timestamptz,

  layer2_participant_id uuid references public.participants(id) on delete set null,
  layer2_features jsonb,
  layer2_submitted_at timestamptz,

  layer3_participant_id uuid references public.participants(id) on delete set null,
  layer3_weights jsonb,
  layer3_scores jsonb,
  layer3_prediction text check (layer3_prediction in ('cat', 'dog', 'car')),
  layer3_submitted_at timestamptz,

  created_at timestamptz not null default now(),
  unique (room_id, round_number, layer1_participant_id)
);

create index if not exists idx_pipelines_room_round
  on public.pipelines (room_id, round_number);

create index if not exists idx_pipelines_l2
  on public.pipelines (room_id, round_number, layer2_participant_id);

create index if not exists idx_pipelines_l3
  on public.pipelines (room_id, round_number, layer3_participant_id);

-- ---------------------------------------------------------------------
-- 2. Row Level Security (direkter Tabellenzugriff für anon gesperrt)
-- ---------------------------------------------------------------------

alter table public.rooms enable row level security;
alter table public.participants enable row level security;
alter table public.pipelines enable row level security;

revoke all on table public.rooms from anon, authenticated;
revoke all on table public.participants from anon, authenticated;
revoke all on table public.pipelines from anon, authenticated;

-- ---------------------------------------------------------------------
-- 3. Interne Hilfsfunktionen (nicht für anon freigegeben)
-- ---------------------------------------------------------------------

create or replace function public._normalize_code(p_code text)
returns text
language sql
immutable
as $$
  select upper(regexp_replace(coalesce(p_code, ''), '[^A-Za-z0-9_-]', '', 'g'));
$$;

create or replace function public._hash_token(p_token text)
returns text
language sql
immutable
set search_path = public, extensions
as $$
  select encode(digest(coalesce(p_token, ''), 'sha256'), 'hex');
$$;

create or replace function public._default_weights()
returns jsonb
language sql
immutable
as $$
  select '{
    "cat": [2, 1, 1, -1, -2],
    "dog": [-1, 1, 2, 1, -1],
    "car": [-2, 1, -2, 2, 2]
  }'::jsonb;
$$;

-- Automatische Bereinigung: Räume (und per ON DELETE CASCADE alle zugehörigen
-- Teilnehmenden und Pipelines) 24 Stunden nach Erstellung endgültig löschen.
create or replace function public._purge_expired_rooms()
returns integer
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_deleted integer := 0;
begin
  if exists (
    select 1 from public.rooms
     where created_at < now() - interval '24 hours'
  ) then
    delete from public.rooms
     where created_at < now() - interval '24 hours';
    get diagnostics v_deleted = row_count;
  end if;
  return v_deleted;
end;
$$;

create or replace function public._image_true_label(p_image_key text)
returns text
language sql
immutable
as $$
  select case p_image_key
    when 'cat_std' then 'cat'
    when 'cat_front' then 'cat'
    when 'cat_box_tricky' then 'cat'
    when 'cat_comic_tricky' then 'cat'
    when 'dog_std' then 'dog'
    when 'husky_tricky' then 'dog'
    when 'car_std' then 'car'
    when 'van_std' then 'car'
    else null
  end;
$$;

create or replace function public._compute_dot(p_features jsonb, p_weights jsonb)
returns numeric
language plpgsql
immutable
as $$
declare
  v_sum numeric := 0;
  v_i integer;
begin
  for v_i in 0..4 loop
    v_sum := v_sum + ((p_features ->> v_i)::numeric * (p_weights ->> v_i)::numeric);
  end loop;
  return round(v_sum, 2);
end;
$$;

create or replace function public._verify_teacher(p_code text, p_pin text)
returns public.rooms
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_code text := public._normalize_code(p_code);
  v_room public.rooms;
begin
  perform public._purge_expired_rooms();
  select * into v_room from public.rooms where code = v_code;
  if not found then
    raise exception 'Raum nicht gefunden oder bereits nach 24 Stunden automatisch gelöscht.' using errcode = 'P0002';
  end if;
  if p_pin is null or length(trim(p_pin)) = 0
     or crypt(trim(p_pin), v_room.teacher_pin_hash) <> v_room.teacher_pin_hash then
    raise exception 'Lehrkraft-PIN ist falsch.' using errcode = '28P01';
  end if;
  return v_room;
end;
$$;

create or replace function public._verify_participant(
  p_code text,
  p_participant_id uuid,
  p_session_token text,
  out out_room_id uuid,
  out out_participant_id uuid
)
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_code text := public._normalize_code(p_code);
  v_room_id uuid;
  v_token_hash text;
begin
  perform public._purge_expired_rooms();
  select id into v_room_id from public.rooms where code = v_code;
  if not found then
    raise exception 'Raum nicht gefunden oder bereits nach 24 Stunden automatisch gelöscht.' using errcode = 'P0002';
  end if;
  select id, session_token_hash into out_participant_id, v_token_hash
    from public.participants
    where id = p_participant_id and room_id = v_room_id;
  if not found then
    raise exception 'Teilnehmer nicht gefunden.' using errcode = 'P0002';
  end if;
  if p_session_token is null
     or public._hash_token(p_session_token) <> v_token_hash then
    raise exception 'Ungültige Sitzung. Bitte erneut beitreten.' using errcode = '28P01';
  end if;
  out_room_id := v_room_id;
end;
$$;

-- Atomare Phasen-Weiterleitung mit garantierter Zufalls-Zuweisung (Derangement)
create or replace function public._assign_layer2(p_room_id uuid, p_round integer)
returns integer
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_pipe_ids uuid[];
  v_owners uuid[];
  v_targets uuid[];
  v_n integer;
  v_i integer;
  v_j integer;
  v_attempt integer;
  v_ok boolean;
  v_tmp uuid;
  v_assigned integer := 0;
begin
  -- Alle eingereichten Skizzen der aktuellen Runde in zufälliger Reihenfolge
  select array_agg(id order by rnd), array_agg(layer1_participant_id order by rnd)
    into v_pipe_ids, v_owners
  from (
    select id, layer1_participant_id, random() as rnd
    from public.pipelines
    where room_id = p_room_id
      and round_number = p_round
      and layer1_submitted_at is not null
  ) s;

  v_n := coalesce(array_length(v_pipe_ids, 1), 0);
  if v_n = 0 then
    return 0;
  end if;

  -- Alte Phase-2-Zuweisung sauber zurücksetzen
  update public.pipelines
     set layer2_participant_id = null
   where room_id = p_room_id and round_number = p_round;

  if v_n = 1 then
    -- Fallback bei nur 1 Testperson
    update public.pipelines
       set layer2_participant_id = v_owners[1]
     where id = v_pipe_ids[1];
    return 1;
  end if;

  -- Zufälliges Derangement: erst zufällig mischen + zyklischer Shift (+1 mod n)
  -- Ein zyklischer Shift um +1 auf einer zufälligen Permutation garantiert 0 Fixpunkte!
  v_targets := array[]::uuid[];
  for v_i in 1..v_n loop
    v_j := case when v_i = v_n then 1 else v_i + 1 end;
    v_targets := array_append(v_targets, v_owners[v_j]);
  end loop;

  -- Zusätzlich versuchen, eine noch zufälligere Derangement-Permutation zu ziehen
  for v_attempt in 1..25 loop
    declare
      v_cand uuid[] := v_owners;
    begin
      -- Fisher-Yates Shuffle
      for v_i in reverse v_n..2 loop
        v_j := 1 + floor(random() * v_i)::integer;
        v_tmp := v_cand[v_i];
        v_cand[v_i] := v_cand[v_j];
        v_cand[v_j] := v_tmp;
      end loop;
      v_ok := true;
      for v_i in 1..v_n loop
        if v_cand[v_i] = v_owners[v_i] then
          v_ok := false;
          exit;
        end if;
      end loop;
      if v_ok then
        v_targets := v_cand;
        exit;
      end if;
    end;
  end loop;

  for v_i in 1..v_n loop
    update public.pipelines
       set layer2_participant_id = v_targets[v_i]
     where id = v_pipe_ids[v_i];
    v_assigned := v_assigned + 1;
  end loop;

  return v_assigned;
end;
$$;

create or replace function public._assign_layer3(p_room_id uuid, p_round integer)
returns integer
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_pipe_ids uuid[];
  v_l1 uuid[];
  v_l2 uuid[];
  v_pool uuid[];
  v_targets uuid[];
  v_n integer;
  v_i integer;
  v_j integer;
  v_attempt integer;
  v_ok boolean;
  v_tmp uuid;
  v_assigned integer := 0;
begin
  select
    array_agg(id order by rnd),
    array_agg(layer1_participant_id order by rnd),
    array_agg(layer2_participant_id order by rnd)
    into v_pipe_ids, v_l1, v_l2
  from (
    select id, layer1_participant_id, layer2_participant_id, random() as rnd
    from public.pipelines
    where room_id = p_room_id
      and round_number = p_round
      and layer2_submitted_at is not null
  ) s;

  v_n := coalesce(array_length(v_pipe_ids, 1), 0);
  if v_n = 0 then
    return 0;
  end if;

  update public.pipelines
     set layer3_participant_id = null
   where room_id = p_room_id and round_number = p_round;

  -- Empfänger-Pool ist die Menge der Schicht-2-Autoren (oder Fallback auf Schicht-1)
  v_pool := array[]::uuid[];
  for v_i in 1..v_n loop
    v_pool := array_append(v_pool, coalesce(v_l2[v_i], v_l1[v_i]));
  end loop;

  if v_n = 1 then
    update public.pipelines
       set layer3_participant_id = v_pool[1]
     where id = v_pipe_ids[1];
    return 1;
  end if;

  v_ok := false;

  -- Versuch 1 (bei >= 3 Personen): weder Schicht-1-Autor noch Schicht-2-Autor
  if v_n >= 3 then
    for v_attempt in 1..80 loop
      declare
        v_cand uuid[] := v_pool;
      begin
        for v_i in reverse v_n..2 loop
          v_j := 1 + floor(random() * v_i)::integer;
          v_tmp := v_cand[v_i];
          v_cand[v_i] := v_cand[v_j];
          v_cand[v_j] := v_tmp;
        end loop;
        v_ok := true;
        for v_i in 1..v_n loop
          if v_cand[v_i] = v_l1[v_i] or v_cand[v_i] = v_l2[v_i] then
            v_ok := false;
            exit;
          end if;
        end loop;
        if v_ok then
          v_targets := v_cand;
          exit;
        end if;
      end;
    end loop;

    -- Deterministischer Fallback für n >= 3 über zyklische Verschiebung
    if not v_ok then
      declare
        v_offset integer;
      begin
        for v_offset in 1..(v_n - 1) loop
          v_ok := true;
          v_targets := array[]::uuid[];
          for v_i in 1..v_n loop
            v_j := ((v_i - 1 + v_offset) % v_n) + 1;
            if v_pool[v_j] = v_l1[v_i] or v_pool[v_j] = v_l2[v_i] then
              v_ok := false;
              exit;
            end if;
            v_targets := array_append(v_targets, v_pool[v_j]);
          end loop;
          if v_ok then
            exit;
          end if;
        end loop;
      end;
    end if;
  end if;

  -- Versuch 2 (Fallback bei n = 2 oder fehlender perfekter Trennung): mindestens ungleich Schicht-2-Autor
  if not v_ok then
    for v_attempt in 1..30 loop
      declare
        v_cand uuid[] := v_pool;
      begin
        for v_i in reverse v_n..2 loop
          v_j := 1 + floor(random() * v_i)::integer;
          v_tmp := v_cand[v_i];
          v_cand[v_i] := v_cand[v_j];
          v_cand[v_j] := v_tmp;
        end loop;
        v_ok := true;
        for v_i in 1..v_n loop
          if v_cand[v_i] = v_l2[v_i] then
            v_ok := false;
            exit;
          end if;
        end loop;
        if v_ok then
          v_targets := v_cand;
          exit;
        end if;
      end;
    end loop;
  end if;

  -- Letzter sicherer Fallback: zyklischer Shift +1
  if not v_ok then
    v_targets := array[]::uuid[];
    for v_i in 1..v_n loop
      v_j := case when v_i = v_n then 1 else v_i + 1 end;
      v_targets := array_append(v_targets, v_pool[v_j]);
    end loop;
  end if;

  for v_i in 1..v_n loop
    update public.pipelines
       set layer3_participant_id = v_targets[v_i]
     where id = v_pipe_ids[v_i];
    v_assigned := v_assigned + 1;
  end loop;

  return v_assigned;
end;
$$;

create or replace function public._maybe_auto_advance(p_room_id uuid)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_room public.rooms;
  v_total integer;
  v_done integer;
begin
  select * into v_room from public.rooms where id = p_room_id for update;
  if not found or not v_room.auto_advance then
    return;
  end if;

  if v_room.phase = 'layer1' then
    select count(*), count(*) filter (where layer1_submitted_at is not null)
      into v_total, v_done
    from public.pipelines
    where room_id = v_room.id and round_number = v_room.round_number;

    if v_total > 0 and v_done = v_total then
      perform public._assign_layer2(v_room.id, v_room.round_number);
      update public.rooms set phase = 'layer2', updated_at = now() where id = v_room.id;
    end if;

  elsif v_room.phase = 'layer2' then
    select count(*), count(*) filter (where layer2_submitted_at is not null)
      into v_total, v_done
    from public.pipelines
    where room_id = v_room.id
      and round_number = v_room.round_number
      and layer2_participant_id is not null;

    if v_total > 0 and v_done = v_total then
      perform public._assign_layer3(v_room.id, v_room.round_number);
      update public.rooms set phase = 'layer3', updated_at = now() where id = v_room.id;
    end if;

  elsif v_room.phase = 'layer3' then
    select count(*), count(*) filter (where layer3_submitted_at is not null)
      into v_total, v_done
    from public.pipelines
    where room_id = v_room.id
      and round_number = v_room.round_number
      and layer3_participant_id is not null;

    if v_total > 0 and v_done = v_total then
      update public.rooms set phase = 'reveal', updated_at = now() where id = v_room.id;
    end if;
  end if;
end;
$$;

revoke all on function public._normalize_code(text) from public, anon, authenticated;
revoke all on function public._hash_token(text) from public, anon, authenticated;
revoke all on function public._default_weights() from public, anon, authenticated;
revoke all on function public._purge_expired_rooms() from public, anon, authenticated;
revoke all on function public._image_true_label(text) from public, anon, authenticated;
revoke all on function public._compute_dot(jsonb, jsonb) from public, anon, authenticated;
revoke all on function public._verify_teacher(text, text) from public, anon, authenticated;
revoke all on function public._verify_participant(text, uuid, text) from public, anon, authenticated;
revoke all on function public._assign_layer2(uuid, integer) from public, anon, authenticated;
revoke all on function public._assign_layer3(uuid, integer) from public, anon, authenticated;
revoke all on function public._maybe_auto_advance(uuid) from public, anon, authenticated;

-- ---------------------------------------------------------------------
-- 4. Öffentliche RPC-Funktionen für Lehrkraft
-- ---------------------------------------------------------------------

create or replace function public.create_room(
  p_code text,
  p_pin text,
  p_image_set text default 'standard',
  p_mode text default 'training',
  p_auto_advance boolean default false
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_code text := public._normalize_code(p_code);
  v_room public.rooms;
begin
  perform public._purge_expired_rooms();
  if length(v_code) < 3 or length(v_code) > 16 then
    raise exception 'Der Raumcode muss 3 bis 16 Zeichen lang sein (A-Z, 0-9, -, _).';
  end if;
  if p_pin is null or length(trim(p_pin)) < 4 then
    raise exception 'Die Lehrkraft-PIN muss mindestens 4 Zeichen haben.';
  end if;
  if p_image_set not in ('standard', 'tricky') then
    raise exception 'Ungültiges Bildset.';
  end if;
  if p_mode not in ('inference', 'training') then
    raise exception 'Ungültiger Modus.';
  end if;

  if exists (select 1 from public.rooms where code = v_code) then
    raise exception 'Dieser Raumcode existiert bereits. Bitte anderen Code wählen oder mit PIN öffnen.';
  end if;

  insert into public.rooms (code, teacher_pin_hash, image_set, mode, auto_advance)
  values (
    v_code,
    crypt(trim(p_pin), gen_salt('bf')),
    p_image_set,
    p_mode,
    coalesce(p_auto_advance, false)
  )
  returning * into v_room;

  return jsonb_build_object(
    'code', v_room.code,
    'phase', v_room.phase,
    'round_number', v_room.round_number,
    'image_set', v_room.image_set,
    'mode', v_room.mode,
    'auto_advance', v_room.auto_advance,
    'created_at', v_room.created_at,
    'expires_at', v_room.created_at + interval '24 hours'
  );
end;
$$;

create or replace function public.teacher_get_dashboard(p_code text, p_pin text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_room public.rooms;
  v_participants jsonb;
  v_chains jsonb := '[]'::jsonb;
  v_l1_total integer := 0;
  v_l1_done integer := 0;
  v_l2_total integer := 0;
  v_l2_done integer := 0;
  v_l3_total integer := 0;
  v_l3_done integer := 0;
  v_correct integer := 0;
  v_evaluated integer := 0;
begin
  v_room := public._verify_teacher(p_code, p_pin);

  select coalesce(jsonb_agg(
    jsonb_build_object(
      'id', p.id,
      'nickname', p.nickname,
      'online', (p.last_seen_at > now() - interval '15 seconds'),
      'l1_assigned', exists(
        select 1 from public.pipelines pl
        where pl.room_id = v_room.id and pl.round_number = v_room.round_number
          and pl.layer1_participant_id = p.id
      ),
      'l1_done', exists(
        select 1 from public.pipelines pl
        where pl.room_id = v_room.id and pl.round_number = v_room.round_number
          and pl.layer1_participant_id = p.id and pl.layer1_submitted_at is not null
      ),
      'l2_assigned', exists(
        select 1 from public.pipelines pl
        where pl.room_id = v_room.id and pl.round_number = v_room.round_number
          and pl.layer2_participant_id = p.id
      ),
      'l2_done', exists(
        select 1 from public.pipelines pl
        where pl.room_id = v_room.id and pl.round_number = v_room.round_number
          and pl.layer2_participant_id = p.id and pl.layer2_submitted_at is not null
      ),
      'l3_assigned', exists(
        select 1 from public.pipelines pl
        where pl.room_id = v_room.id and pl.round_number = v_room.round_number
          and pl.layer3_participant_id = p.id
      ),
      'l3_done', exists(
        select 1 from public.pipelines pl
        where pl.room_id = v_room.id and pl.round_number = v_room.round_number
          and pl.layer3_participant_id = p.id and pl.layer3_submitted_at is not null
      )
    ) order by p.created_at asc
  ), '[]'::jsonb)
  into v_participants
  from public.participants p
  where p.room_id = v_room.id;

  if v_room.round_number > 0 then
    select
      count(*),
      count(*) filter (where layer1_submitted_at is not null),
      count(*) filter (where layer2_participant_id is not null),
      count(*) filter (where layer2_submitted_at is not null),
      count(*) filter (where layer3_participant_id is not null),
      count(*) filter (where layer3_submitted_at is not null)
    into v_l1_total, v_l1_done, v_l2_total, v_l2_done, v_l3_total, v_l3_done
    from public.pipelines
    where room_id = v_room.id and round_number = v_room.round_number;

    if v_room.phase = 'reveal' then
      select
        coalesce(jsonb_agg(
          jsonb_build_object(
            'id', pl.id,
            'image_key', pl.image_key,
            'true_label', pl.true_label,
            'l1_nickname', p1.nickname,
            'layer1_sketch', pl.layer1_sketch,
            'layer1_mode', pl.layer1_mode,
            'l2_nickname', p2.nickname,
            'layer2_features', pl.layer2_features,
            'l3_nickname', p3.nickname,
            'layer3_weights', pl.layer3_weights,
            'layer3_scores', pl.layer3_scores,
            'layer3_prediction', pl.layer3_prediction,
            'correct', (pl.layer3_prediction is not null and pl.layer3_prediction = pl.true_label)
          ) order by (pl.layer3_prediction is not null and pl.layer3_prediction = pl.true_label) asc, pl.created_at asc
        ), '[]'::jsonb),
        count(*) filter (where pl.layer3_prediction is not null),
        count(*) filter (where pl.layer3_prediction is not null and pl.layer3_prediction = pl.true_label)
      into v_chains, v_evaluated, v_correct
      from public.pipelines pl
      left join public.participants p1 on p1.id = pl.layer1_participant_id
      left join public.participants p2 on p2.id = pl.layer2_participant_id
      left join public.participants p3 on p3.id = pl.layer3_participant_id
      where pl.room_id = v_room.id and pl.round_number = v_room.round_number;
    end if;
  end if;

  return jsonb_build_object(
    'room', jsonb_build_object(
      'code', v_room.code,
      'phase', v_room.phase,
      'round_number', v_room.round_number,
      'image_set', v_room.image_set,
      'mode', v_room.mode,
      'auto_advance', v_room.auto_advance,
      'created_at', v_room.created_at,
      'expires_at', v_room.created_at + interval '24 hours'
    ),
    'participants', v_participants,
    'progress', jsonb_build_object(
      'l1_total', v_l1_total,
      'l1_done', v_l1_done,
      'l2_total', v_l2_total,
      'l2_done', v_l2_done,
      'l3_total', v_l3_total,
      'l3_done', v_l3_done,
      'evaluated', v_evaluated,
      'correct', v_correct
    ),
    'chains', v_chains
  );
end;
$$;

create or replace function public.teacher_update_settings(
  p_code text,
  p_pin text,
  p_image_set text default null,
  p_mode text default null,
  p_auto_advance boolean default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_room public.rooms;
begin
  v_room := public._verify_teacher(p_code, p_pin);

  if p_image_set is not null and p_image_set not in ('standard', 'tricky') then
    raise exception 'Ungültiges Bildset.';
  end if;
  if p_mode is not null and p_mode not in ('inference', 'training') then
    raise exception 'Ungültiger Modus.';
  end if;

  update public.rooms
     set image_set = coalesce(p_image_set, image_set),
         mode = coalesce(p_mode, mode),
         auto_advance = coalesce(p_auto_advance, auto_advance),
         updated_at = now()
   where id = v_room.id
   returning * into v_room;

  return jsonb_build_object(
    'code', v_room.code,
    'phase', v_room.phase,
    'round_number', v_room.round_number,
    'image_set', v_room.image_set,
    'mode', v_room.mode,
    'auto_advance', v_room.auto_advance,
    'created_at', v_room.created_at,
    'expires_at', v_room.created_at + interval '24 hours'
  );
end;
$$;

create or replace function public.teacher_start_round(
  p_code text,
  p_pin text,
  p_image_set text default 'standard',
  p_mode text default 'training',
  p_auto_advance boolean default false
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_room public.rooms;
  v_new_round integer;
  v_pool text[];
  v_pool_len integer;
  v_part_ids uuid[];
  v_part_count integer;
  v_i integer;
  v_img text;
  v_start_offset integer;
begin
  v_room := public._verify_teacher(p_code, p_pin);

  if p_image_set not in ('standard', 'tricky') then
    raise exception 'Ungültiges Bildset.';
  end if;
  if p_mode not in ('inference', 'training') then
    raise exception 'Ungültiger Modus.';
  end if;

  select array_agg(id order by random())
    into v_part_ids
  from public.participants
  where room_id = v_room.id;

  v_part_count := coalesce(array_length(v_part_ids, 1), 0);
  if v_part_count = 0 then
    raise exception 'Es sind noch keine Schülerinnen und Schüler im Raum.';
  end if;

  if p_image_set = 'standard' then
    v_pool := array['cat_std', 'dog_std', 'car_std', 'cat_front', 'van_std'];
  else
    v_pool := array['husky_tricky', 'cat_box_tricky', 'cat_comic_tricky'];
  end if;
  v_pool_len := array_length(v_pool, 1);

  -- Bildpool ebenfalls einmal zufällig mischen, damit auch kleine Klassen gute Vielfalt bekommen
  v_start_offset := floor(random() * v_pool_len)::integer;
  v_new_round := v_room.round_number + 1;

  update public.rooms
     set phase = 'layer1',
         round_number = v_new_round,
         image_set = p_image_set,
         mode = p_mode,
         auto_advance = coalesce(p_auto_advance, false),
         updated_at = now()
   where id = v_room.id
   returning * into v_room;

  for v_i in 1..v_part_count loop
    v_img := v_pool[((v_i - 1 + v_start_offset) % v_pool_len) + 1];
    insert into public.pipelines (
      room_id, round_number, image_key, true_label, layer1_participant_id
    ) values (
      v_room.id, v_new_round, v_img, public._image_true_label(v_img), v_part_ids[v_i]
    );
  end loop;

  return public.teacher_get_dashboard(p_code, p_pin);
end;
$$;

create or replace function public.teacher_advance_phase(
  p_code text,
  p_pin text,
  p_target_phase text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_room public.rooms;
  v_assigned integer;
begin
  v_room := public._verify_teacher(p_code, p_pin);

  if p_target_phase not in ('lobby', 'layer2', 'layer3', 'reveal') then
    raise exception 'Ungültige Zielphase.';
  end if;

  if p_target_phase = 'lobby' then
    update public.rooms
       set phase = 'lobby', updated_at = now()
     where id = v_room.id;

  elsif p_target_phase = 'layer2' then
    v_assigned := public._assign_layer2(v_room.id, v_room.round_number);
    if v_assigned = 0 then
      raise exception 'Es wurde noch keine Skizze aus Phase 1 eingereicht.';
    end if;
    update public.rooms
       set phase = 'layer2', updated_at = now()
     where id = v_room.id;

  elsif p_target_phase = 'layer3' then
    v_assigned := public._assign_layer3(v_room.id, v_room.round_number);
    if v_assigned = 0 then
      raise exception 'Es wurde noch kein Merkmalsvektor aus Phase 2 eingereicht.';
    end if;
    update public.rooms
       set phase = 'layer3', updated_at = now()
     where id = v_room.id;

  elsif p_target_phase = 'reveal' then
    update public.rooms
       set phase = 'reveal', updated_at = now()
     where id = v_room.id;
  end if;

  return public.teacher_get_dashboard(p_code, p_pin);
end;
$$;

create or replace function public.teacher_remove_participant(
  p_code text,
  p_pin text,
  p_participant_id uuid
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_room public.rooms;
begin
  v_room := public._verify_teacher(p_code, p_pin);
  delete from public.participants
   where id = p_participant_id and room_id = v_room.id;
  return public.teacher_get_dashboard(p_code, p_pin);
end;
$$;

-- ---------------------------------------------------------------------
-- 5. Öffentliche RPC-Funktionen für Schülerinnen & Schüler
-- ---------------------------------------------------------------------

create or replace function public.join_room(
  p_code text,
  p_nickname text,
  p_existing_participant_id uuid default null,
  p_existing_token text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_code text := public._normalize_code(p_code);
  v_nick text := trim(coalesce(p_nickname, ''));
  v_room public.rooms;
  v_part public.participants;
  v_token text;
begin
  perform public._purge_expired_rooms();
  select * into v_room from public.rooms where code = v_code;
  if not found then
    raise exception 'Raumcode nicht gefunden oder bereits nach 24 Stunden automatisch gelöscht.';
  end if;

  -- Versuch: Bestehende Sitzung (Reload auf iPad) wiederherstellen
  if p_existing_participant_id is not null and p_existing_token is not null then
    select * into v_part
      from public.participants
      where id = p_existing_participant_id
        and room_id = v_room.id
        and session_token_hash = public._hash_token(p_existing_token);
    if found then
      update public.participants set last_seen_at = now() where id = v_part.id;
      return jsonb_build_object(
        'room_code', v_room.code,
        'participant_id', v_part.id,
        'nickname', v_part.nickname,
        'session_token', p_existing_token
      );
    end if;
  end if;

  if char_length(v_nick) < 1 or char_length(v_nick) > 32 then
    raise exception 'Bitte einen Nickname mit 1 bis 32 Zeichen eingeben.';
  end if;

  if exists (
    select 1 from public.participants
    where room_id = v_room.id and lower(nickname) = lower(v_nick)
  ) then
    raise exception 'Dieser Nickname ist in diesem Raum schon vergeben.';
  end if;

  v_token := encode(gen_random_bytes(24), 'hex');

  insert into public.participants (room_id, nickname, session_token_hash, last_seen_at)
  values (v_room.id, v_nick, public._hash_token(v_token), now())
  returning * into v_part;

  return jsonb_build_object(
    'room_code', v_room.code,
    'participant_id', v_part.id,
    'nickname', v_part.nickname,
    'session_token', v_token
  );
end;
$$;

create or replace function public.get_student_state(
  p_code text,
  p_participant_id uuid,
  p_session_token text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_room public.rooms;
  v_part public.participants;
  v_room_id uuid;
  v_part_id uuid;
  v_total_participants integer := 0;
  v_total_phase integer := 0;
  v_done_phase integer := 0;
  v_pl public.pipelines;
  v_eval_chain jsonb := null;
  v_started_chain jsonb := null;
  v_task jsonb := null;
begin
  select out_room_id, out_participant_id
    into v_room_id, v_part_id
  from public._verify_participant(p_code, p_participant_id, p_session_token);
  select * into v_room from public.rooms where id = v_room_id;
  select * into v_part from public.participants where id = v_part_id;

  update public.participants set last_seen_at = now() where id = v_part.id;

  select count(*) into v_total_participants
  from public.participants
  where room_id = v_room.id;

  if v_room.phase = 'layer1' and v_room.round_number > 0 then
    select count(*), count(*) filter (where layer1_submitted_at is not null)
      into v_total_phase, v_done_phase
    from public.pipelines
    where room_id = v_room.id and round_number = v_room.round_number;

    select * into v_pl
    from public.pipelines
    where room_id = v_room.id
      and round_number = v_room.round_number
      and layer1_participant_id = v_part.id;

    if found then
      -- Nur Bild-ID für Schicht 1 (kein Ziel-Label nötig)
      v_task := jsonb_build_object(
        'pipeline_id', v_pl.id,
        'image_key', v_pl.image_key,
        'submitted', (v_pl.layer1_submitted_at is not null),
        'layer1_mode', v_pl.layer1_mode
      );
    end if;

  elsif v_room.phase = 'layer2' and v_room.round_number > 0 then
    select count(*), count(*) filter (where layer2_submitted_at is not null)
      into v_total_phase, v_done_phase
    from public.pipelines
    where room_id = v_room.id
      and round_number = v_room.round_number
      and layer2_participant_id is not null;

    select * into v_pl
    from public.pipelines
    where room_id = v_room.id
      and round_number = v_room.round_number
      and layer2_participant_id = v_part.id;

    if found then
      -- Strikte Barriere: NUR die Kanten-Skizze, KEIN Originalbild, KEIN Label, KEIN Name!
      v_task := jsonb_build_object(
        'pipeline_id', v_pl.id,
        'layer1_sketch', v_pl.layer1_sketch,
        'layer1_mode', v_pl.layer1_mode,
        'submitted', (v_pl.layer2_submitted_at is not null),
        'submitted_features', v_pl.layer2_features
      );
    end if;

  elsif v_room.phase = 'layer3' and v_room.round_number > 0 then
    select count(*), count(*) filter (where layer3_submitted_at is not null)
      into v_total_phase, v_done_phase
    from public.pipelines
    where room_id = v_room.id
      and round_number = v_room.round_number
      and layer3_participant_id is not null;

    select * into v_pl
    from public.pipelines
    where room_id = v_room.id
      and round_number = v_room.round_number
      and layer3_participant_id = v_part.id;

    if found then
      -- Strikte Barriere: NUR die 5 Zahlenwerte, KEIN Originalbild, KEINE Skizze, KEIN Name!
      v_task := jsonb_build_object(
        'pipeline_id', v_pl.id,
        'layer2_features', v_pl.layer2_features,
        'submitted', (v_pl.layer3_submitted_at is not null),
        'submitted_prediction', v_pl.layer3_prediction,
        'submitted_weights', v_pl.layer3_weights,
        'submitted_scores', v_pl.layer3_scores
      );
    end if;

  elsif v_room.phase = 'reveal' and v_room.round_number > 0 then
    -- 1. Kette, die ich selbst in Schicht 3 bewertet habe
    select jsonb_build_object(
      'id', pl.id,
      'image_key', pl.image_key,
      'true_label', pl.true_label,
      'layer1_sketch', pl.layer1_sketch,
      'layer1_mode', pl.layer1_mode,
      'layer2_features', pl.layer2_features,
      'layer3_weights', pl.layer3_weights,
      'layer3_scores', pl.layer3_scores,
      'layer3_prediction', pl.layer3_prediction,
      'correct', (pl.layer3_prediction is not null and pl.layer3_prediction = pl.true_label)
    ) into v_eval_chain
    from public.pipelines pl
    where pl.room_id = v_room.id
      and pl.round_number = v_room.round_number
      and pl.layer3_participant_id = v_part.id;

    -- 2. Kette meines eigenen Startbilds aus Schicht 1
    select jsonb_build_object(
      'id', pl.id,
      'image_key', pl.image_key,
      'true_label', pl.true_label,
      'layer1_sketch', pl.layer1_sketch,
      'layer1_mode', pl.layer1_mode,
      'layer2_features', pl.layer2_features,
      'layer3_weights', pl.layer3_weights,
      'layer3_scores', pl.layer3_scores,
      'layer3_prediction', pl.layer3_prediction,
      'correct', (pl.layer3_prediction is not null and pl.layer3_prediction = pl.true_label)
    ) into v_started_chain
    from public.pipelines pl
    where pl.room_id = v_room.id
      and pl.round_number = v_room.round_number
      and pl.layer1_participant_id = v_part.id;
  end if;

  return jsonb_build_object(
    'room', jsonb_build_object(
      'code', v_room.code,
      'phase', v_room.phase,
      'round_number', v_room.round_number,
      'image_set', v_room.image_set,
      'mode', v_room.mode,
      'auto_advance', v_room.auto_advance,
      'created_at', v_room.created_at,
      'expires_at', v_room.created_at + interval '24 hours'
    ),
    'participant', jsonb_build_object(
      'id', v_part.id,
      'nickname', v_part.nickname
    ),
    'counts', jsonb_build_object(
      'participants', v_total_participants,
      'phase_total', v_total_phase,
      'phase_done', v_done_phase
    ),
    'task', v_task,
    'reveal', case when v_room.phase = 'reveal' then jsonb_build_object(
      'evaluated_chain', v_eval_chain,
      'started_chain', v_started_chain
    ) else null end
  );
end;
$$;

create or replace function public.submit_layer1(
  p_code text,
  p_participant_id uuid,
  p_session_token text,
  p_sketch text,
  p_mode text default 'canvas'
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_room public.rooms;
  v_part public.participants;
  v_room_id uuid;
  v_part_id uuid;
begin
  select out_room_id, out_participant_id
    into v_room_id, v_part_id
  from public._verify_participant(p_code, p_participant_id, p_session_token);
  select * into v_room from public.rooms where id = v_room_id;
  select * into v_part from public.participants where id = v_part_id;

  if v_room.phase <> 'layer1' then
    raise exception 'Phase 1 ist derzeit nicht geöffnet.';
  end if;
  if p_mode not in ('canvas', 'grid') then
    raise exception 'Ungültiger Zeichenmodus.';
  end if;
  if p_sketch is null
     or left(p_sketch, 22) <> 'data:image/png;base64,'
     or length(p_sketch) > 250000 then
    raise exception 'Ungültiges Skizzenformat (nur kompakte PNG-Daten erlaubt).';
  end if;

  update public.pipelines
     set layer1_sketch = p_sketch,
         layer1_mode = p_mode,
         layer1_submitted_at = now()
   where room_id = v_room.id
     and round_number = v_room.round_number
     and layer1_participant_id = v_part.id;

  if not found then
    raise exception 'Keine Aufgabe für diese Runde gefunden.';
  end if;

  perform public._maybe_auto_advance(v_room.id);
  return public.get_student_state(p_code, p_participant_id, p_session_token);
end;
$$;

create or replace function public.submit_layer2(
  p_code text,
  p_participant_id uuid,
  p_session_token text,
  p_features jsonb
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_room public.rooms;
  v_part public.participants;
  v_room_id uuid;
  v_part_id uuid;
  v_i integer;
  v_val numeric;
begin
  select out_room_id, out_participant_id
    into v_room_id, v_part_id
  from public._verify_participant(p_code, p_participant_id, p_session_token);
  select * into v_room from public.rooms where id = v_room_id;
  select * into v_part from public.participants where id = v_part_id;

  if v_room.phase <> 'layer2' then
    raise exception 'Phase 2 ist derzeit nicht geöffnet.';
  end if;
  if p_features is null or jsonb_typeof(p_features) <> 'array' or jsonb_array_length(p_features) <> 5 then
    raise exception 'Es müssen exakt 5 Zahlenwerte übermittelt werden.';
  end if;

  for v_i in 0..4 loop
    if jsonb_typeof(p_features -> v_i) <> 'number' then
      raise exception 'Alle 5 Merkmale müssen Zahlen zwischen 0 und 3 sein.';
    end if;
    v_val := (p_features ->> v_i)::numeric;
    if v_val < 0 or v_val > 3 or v_val <> trunc(v_val) then
      raise exception 'Jedes Merkmal muss eine ganze Zahl von 0 bis 3 sein.';
    end if;
  end loop;

  update public.pipelines
     set layer2_features = p_features,
         layer2_submitted_at = now()
   where room_id = v_room.id
     and round_number = v_room.round_number
     and layer2_participant_id = v_part.id;

  if not found then
    raise exception 'Keine Aufgabe für Phase 2 gefunden.';
  end if;

  perform public._maybe_auto_advance(v_room.id);
  return public.get_student_state(p_code, p_participant_id, p_session_token);
end;
$$;

create or replace function public.submit_layer3(
  p_code text,
  p_participant_id uuid,
  p_session_token text,
  p_weights jsonb default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_room public.rooms;
  v_part public.participants;
  v_room_id uuid;
  v_part_id uuid;
  v_pl public.pipelines;
  v_weights jsonb;
  v_cls text;
  v_i integer;
  v_val numeric;
  v_score_cat numeric;
  v_score_dog numeric;
  v_score_car numeric;
  v_pred text;
begin
  select out_room_id, out_participant_id
    into v_room_id, v_part_id
  from public._verify_participant(p_code, p_participant_id, p_session_token);
  select * into v_room from public.rooms where id = v_room_id;
  select * into v_part from public.participants where id = v_part_id;

  if v_room.phase <> 'layer3' then
    raise exception 'Phase 3 ist derzeit nicht geöffnet.';
  end if;

  select * into v_pl
  from public.pipelines
  where room_id = v_room.id
    and round_number = v_room.round_number
    and layer3_participant_id = v_part.id;

  if not found then
    raise exception 'Keine Aufgabe für Phase 3 gefunden.';
  end if;

  -- Im Inferenz-Modus werden die Standardgewichte serverseitig erzwungen
  if v_room.mode = 'inference' or p_weights is null then
    v_weights := public._default_weights();
  else
    v_weights := p_weights;
    foreach v_cls in array array['cat', 'dog', 'car'] loop
      if not (v_weights ? v_cls)
         or jsonb_typeof(v_weights -> v_cls) <> 'array'
         or jsonb_array_length(v_weights -> v_cls) <> 5 then
        raise exception 'Gewichtsmatrix ist unvollständig.';
      end if;
      for v_i in 0..4 loop
        if jsonb_typeof((v_weights -> v_cls) -> v_i) <> 'number' then
          raise exception 'Gewichte müssen Zahlen zwischen -2 und +2 sein.';
        end if;
        v_val := ((v_weights -> v_cls) ->> v_i)::numeric;
        if v_val < -2 or v_val > 2 then
          raise exception 'Gewichte müssen im Bereich -2 bis +2 liegen.';
        end if;
      end loop;
    end loop;
  end if;

  -- Punktzahlen und Gewinnerklasse direkt auf dem Server berechnen
  v_score_cat := public._compute_dot(v_pl.layer2_features, v_weights -> 'cat');
  v_score_dog := public._compute_dot(v_pl.layer2_features, v_weights -> 'dog');
  v_score_car := public._compute_dot(v_pl.layer2_features, v_weights -> 'car');

  if v_score_cat >= v_score_dog and v_score_cat >= v_score_car then
    v_pred := 'cat';
  elsif v_score_dog >= v_score_cat and v_score_dog >= v_score_car then
    v_pred := 'dog';
  else
    v_pred := 'car';
  end if;

  update public.pipelines
     set layer3_weights = v_weights,
         layer3_scores = jsonb_build_object(
           'cat', v_score_cat,
           'dog', v_score_dog,
           'car', v_score_car
         ),
         layer3_prediction = v_pred,
         layer3_submitted_at = now()
   where id = v_pl.id;

  perform public._maybe_auto_advance(v_room.id);
  return public.get_student_state(p_code, p_participant_id, p_session_token);
end;
$$;

-- ---------------------------------------------------------------------
-- 6. Ausführungsrechte für anon-Rolle (ausschließlich RPCs)
-- ---------------------------------------------------------------------

grant execute on function public.create_room(text, text, text, text, boolean) to anon, authenticated;
grant execute on function public.teacher_get_dashboard(text, text) to anon, authenticated;
grant execute on function public.teacher_update_settings(text, text, text, text, boolean) to anon, authenticated;
grant execute on function public.teacher_start_round(text, text, text, text, boolean) to anon, authenticated;
grant execute on function public.teacher_advance_phase(text, text, text) to anon, authenticated;
grant execute on function public.teacher_remove_participant(text, text, uuid) to anon, authenticated;
grant execute on function public.join_room(text, text, uuid, text) to anon, authenticated;
grant execute on function public.get_student_state(text, uuid, text) to anon, authenticated;
grant execute on function public.submit_layer1(text, uuid, text, text, text) to anon, authenticated;
grant execute on function public.submit_layer2(text, uuid, text, jsonb) to anon, authenticated;
grant execute on function public.submit_layer3(text, uuid, text, jsonb) to anon, authenticated;

-- ---------------------------------------------------------------------
-- 7. Hintergrund-Aufräumen nach 24 Stunden (optional via pg_cron)
-- ---------------------------------------------------------------------
-- Hinweis: Auch ohne pg_cron löscht public._purge_expired_rooms() jeden
-- Raum samt Teilnehmenden und Pipelines zuverlässig, sobald 24 Stunden
-- nach Erstellung vergangen sind und die App aufgerufen wird.
-- Wenn in Supabase unter "Database -> Extensions" die Erweiterung
-- "pg_cron" aktiviert ist, richtet dieser Block zusätzlich einen
-- stündlichen Aufräum-Job direkt in der Datenbank ein:
do $$
begin
  if exists (select 1 from pg_extension where extname = 'pg_cron') then
    perform cron.unschedule('deeplearning-purge-expired-rooms')
      where exists (
        select 1 from cron.job where jobname = 'deeplearning-purge-expired-rooms'
      );
    perform cron.schedule(
      'deeplearning-purge-expired-rooms',
      '15 * * * *',
      $cmd$select public._purge_expired_rooms();$cmd$
    );
  end if;
exception
  when others then
    null;
end;
$$;

-- ---------------------------------------------------------------------
-- 8. Keep-Alive-Tabelle & RPC (verhindert 7-Tage-Inaktivitätspause)
-- ---------------------------------------------------------------------
-- Dummy-Tabelle nur für einen technischen Zeitstempel pro Keep-Alive-Lauf
-- (enthält keinerlei Raum-, Schüler- oder Lehrkraftdaten; für anon gesperrt).
create table if not exists public.keepalive_log (
  id bigint generated always as identity primary key,
  pinged_at timestamptz not null default now(),
  note text not null default 'keepalive'
);

alter table public.keepalive_log enable row level security;
revoke all on table public.keepalive_log from anon, authenticated;

-- Fügt einen neuen Zeitstempel-Eintrag ein (echte Schreibaktivität für
-- Supabase), löscht alte Keep-Alive-Einträge (> 30 Tage) sowie abgelaufene
-- Räume (> 24 Stunden) und gibt keine Nutzerdaten zurück.
create or replace function public.keepalive()
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_purged integer;
  v_id bigint;
  v_pinged_at timestamptz;
begin
  insert into public.keepalive_log (pinged_at, note)
  values (now(), 'keepalive')
  returning id, pinged_at into v_id, v_pinged_at;

  delete from public.keepalive_log
   where pinged_at < now() - interval '30 days';

  v_purged := public._purge_expired_rooms();

  return jsonb_build_object(
    'ok', true,
    'id', v_id,
    'pinged_at', v_pinged_at,
    'purged_rooms', v_purged,
    'checked_at', now()
  );
end;
$$;

grant execute on function public.keepalive() to anon, authenticated;
