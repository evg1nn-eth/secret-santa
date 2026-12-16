-- =====================================================================
--  Тайный Санта — база данных для Supabase
--  Как применить: Supabase → SQL Editor → New query → вставить весь файл → Run
--  ПЕРЕД запуском поменяй пароль организатора в самом низу файла!
-- =====================================================================

create extension if not exists pgcrypto;

-- Настройки игры (одна строка)
create table if not exists settings (
  id          int primary key default 1 check (id = 1),
  admin_hash  text not null,
  drawn       boolean not null default false,
  drawn_at    timestamptz
);

-- Участники
create table if not exists players (
  id            uuid primary key default gen_random_uuid(),
  name          text not null,
  pin_hash      text not null,
  token         uuid not null default gen_random_uuid() unique,
  status        text not null default 'pending' check (status in ('pending','approved')),
  wish          text not null default '',
  nowish        text not null default '',
  recipient_id  uuid references players(id) on delete set null,
  fails         int  not null default 0,
  created_at    timestamptz not null default now()
);
create unique index if not exists players_name_uq on players (lower(btrim(name)));

-- Прямой доступ к таблицам закрыт. Всё только через функции ниже.
alter table settings enable row level security;
alter table players  enable row level security;
do $$ begin
  if exists (select 1 from pg_roles where rolname = 'anon') then
    execute 'revoke all on settings, players from anon, authenticated';
  end if;
end $$;

-- ---------------------------------------------------------------------
--  Вспомогательное: проверка пароля организатора
-- ---------------------------------------------------------------------
create or replace function _check_admin(p_pw text) returns void
language plpgsql security definer set search_path = public, extensions as $$
begin
  if not exists (select 1 from settings where id = 1 and admin_hash = crypt(coalesce(p_pw,''), admin_hash)) then
    raise exception 'Неверный пароль организатора';
  end if;
end $$;

-- ---------------------------------------------------------------------
--  Публичные функции (для участников)
-- ---------------------------------------------------------------------

-- Войти или присоединиться: имя + PIN. Возвращает личный токен.
create or replace function join_game(p_name text, p_pin text) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare
  v_name text := btrim(regexp_replace(coalesce(p_name,''), '\s+', ' ', 'g'));
  v_pin  text := btrim(coalesce(p_pin,''));
  p      players%rowtype;
  v_drawn boolean;
begin
  if length(v_name) < 2 or length(v_name) > 40 then
    raise exception 'Имя должно быть от 2 до 40 символов';
  end if;
  if v_pin !~ '^[0-9]{4,8}$' then
    raise exception 'PIN — от 4 до 8 цифр';
  end if;

  select * into p from players where lower(btrim(name)) = lower(v_name);

  if found then
    if p.fails >= 10 then
      raise exception 'Слишком много неверных попыток. Попроси организатора сбросить PIN';
    end if;
    if p.pin_hash <> crypt(v_pin, p.pin_hash) then
      update players set fails = fails + 1 where id = p.id;
      raise exception 'Имя «%» уже занято. Если это ты — проверь PIN', p.name;
    end if;
    update players set fails = 0 where id = p.id;
    return json_build_object('token', p.token, 'created', false);
  end if;

  select drawn into v_drawn from settings where id = 1;
  if v_drawn then
    raise exception 'Жеребьёвка уже прошла, новых участников не принимаем';
  end if;

  insert into players (name, pin_hash) values (v_name, crypt(v_pin, gen_salt('bf')))
  returning * into p;
  return json_build_object('token', p.token, 'created', true);
end $$;

-- Мой профиль + мой получатель (после жеребьёвки)
create or replace function me(p_token uuid) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare
  p players%rowtype;
  r players%rowtype;
  v_drawn boolean;
begin
  select * into p from players where token = p_token;
  if not found then return null; end if;
  select drawn into v_drawn from settings where id = 1;
  if p.recipient_id is not null and v_drawn then
    select * into r from players where id = p.recipient_id;
  end if;
  return json_build_object(
    'name', p.name, 'status', p.status, 'wish', p.wish, 'nowish', p.nowish,
    'drawn', v_drawn,
    'recipient', case when r.id is null then null
                      else json_build_object('name', r.name, 'wish', r.wish, 'nowish', r.nowish) end
  );
end $$;

-- Сохранить анкету
create or replace function save_profile(p_token uuid, p_wish text, p_nowish text) returns void
language plpgsql security definer set search_path = public, extensions as $$
begin
  if length(coalesce(p_wish,'')) > 1000 or length(coalesce(p_nowish,'')) > 1000 then
    raise exception 'Слишком длинный текст (максимум 1000 символов)';
  end if;
  update players set wish = btrim(coalesce(p_wish,'')), nowish = btrim(coalesce(p_nowish,''))
  where token = p_token;
  if not found then raise exception 'Сессия устарела, войди заново'; end if;
end $$;

-- Список игроков для всех (только имена и статус)
create or replace function players_public() returns json
language sql security definer set search_path = public, extensions as $$
  select json_build_object(
    'drawn', (select drawn from settings where id = 1),
    'players', coalesce((select json_agg(json_build_object('name', name, 'status', status) order by created_at)
                         from players), '[]'::json)
  );
$$;

-- ---------------------------------------------------------------------
--  Функции организатора (все требуют пароль)
-- ---------------------------------------------------------------------

create or replace function admin_list(p_pw text) returns json
language plpgsql security definer set search_path = public, extensions as $$
begin
  perform _check_admin(p_pw);
  return json_build_object(
    'drawn', (select drawn from settings where id = 1),
    'players', coalesce((select json_agg(json_build_object(
        'id', id, 'name', name, 'status', status,
        'has_wish', length(wish) > 0, 'locked', fails >= 10, 'created_at', created_at
      ) order by created_at) from players), '[]'::json)
  );
end $$;

create or replace function admin_approve(p_pw text, p_id uuid) returns void
language plpgsql security definer set search_path = public, extensions as $$
begin
  perform _check_admin(p_pw);
  if (select drawn from settings where id = 1) then raise exception 'Жеребьёвка уже прошла'; end if;
  update players set status = 'approved' where id = p_id;
end $$;

create or replace function admin_remove(p_pw text, p_id uuid) returns void
language plpgsql security definer set search_path = public, extensions as $$
begin
  perform _check_admin(p_pw);
  if (select drawn from settings where id = 1) then
    raise exception 'Жеребьёвка уже прошла. Сначала отмени её';
  end if;
  delete from players where id = p_id;
end $$;

create or replace function admin_reset_pin(p_pw text, p_id uuid, p_pin text) returns void
language plpgsql security definer set search_path = public, extensions as $$
begin
  perform _check_admin(p_pw);
  if btrim(coalesce(p_pin,'')) !~ '^[0-9]{4,8}$' then raise exception 'PIN — от 4 до 8 цифр'; end if;
  update players set pin_hash = crypt(btrim(p_pin), gen_salt('bf')), fails = 0 where id = p_id;
end $$;

-- Жеребьёвка: случайный круг, никто не дарит сам себе.
-- Участвуют только подтверждённые игроки.
create or replace function admin_draw(p_pw text) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare
  n int;
begin
  perform _check_admin(p_pw);
  if (select drawn from settings where id = 1) then raise exception 'Жеребьёвка уже прошла'; end if;
  select count(*) into n from players where status = 'approved';
  if n < 3 then raise exception 'Нужно хотя бы 3 подтверждённых участника'; end if;

  update players set recipient_id = null where recipient_id is not null;

  with s as (
    select id, row_number() over (order by random()) as rn from players where status = 'approved'
  )
  update players p set recipient_id = s2.id
  from s s1 join s s2 on s2.rn = (s1.rn % n) + 1
  where p.id = s1.id;

  update settings set drawn = true, drawn_at = now() where id = 1;
  return json_build_object('count', n);
end $$;

create or replace function admin_undo_draw(p_pw text) returns void
language plpgsql security definer set search_path = public, extensions as $$
begin
  perform _check_admin(p_pw);
  update players set recipient_id = null where recipient_id is not null;
  update settings set drawn = false, drawn_at = null where id = 1;
end $$;

-- Доступ к функциям: служебную закрываем, остальные открываем для сайта
revoke all on function _check_admin(text) from public;
do $$ begin
  if exists (select 1 from pg_roles where rolname = 'anon') then
    execute 'revoke all on function _check_admin(text) from anon, authenticated';
    execute 'grant execute on function join_game(text,text), me(uuid), save_profile(uuid,text,text),
             players_public(), admin_list(text), admin_approve(text,uuid), admin_remove(text,uuid),
             admin_reset_pin(text,uuid,text), admin_draw(text), admin_undo_draw(text) to anon';
  end if;
end $$;

-- =====================================================================
--  ПАРОЛЬ ОРГАНИЗАТОРА — поменяй 'поменяй-меня' на свой и запусти файл.
--  Чтобы сменить пароль позже — запусти только эту строку с новым паролем.
-- =====================================================================
insert into settings (id, admin_hash) values (1, crypt('поменяй-меня', gen_salt('bf')))
on conflict (id) do update set admin_hash = excluded.admin_hash;
