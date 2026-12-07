-- 디스코드 승인 — 최고 관리자 승인 대상은 디스코드에서 먼저 승인받아야 콘솔에서 적용할 수 있다.
--
-- 콘솔 계정 하나가 털려도 AWS가 바뀌지 않게 하려는 것이라, 이 기록은 콘솔(로그인한 사용자)이 쓸 수 없어야 한다.
-- 지금 정책은 관리자면 aws_requests의 모든 칸을 고칠 수 있으므로 트리거로 막는다.
-- 서버 함수(service_role)만 쓴다.

alter table public.aws_requests
  add column if not exists discord_message_id text,        -- 디스코드에 올린 승인 요청 메시지
  add column if not exists discord_hash text,              -- 그때의 신청 내용 지문. 승인 뒤 내용을 바꿔치기하면 어긋난다
  add column if not exists discord_approved_at timestamptz,
  add column if not exists discord_approver_id text,
  add column if not exists discord_approver_name text,
  add column if not exists discord_error text;             -- 디스코드에 올리지 못했을 때의 이유. 올라가면 지운다

-- 디스코드에서 승인할 수 있는 사람 = 이 번호가 적힌 최고 관리자
alter table public.admins add column if not exists discord_id text;

create or replace function public.guard_discord_columns() returns trigger
language plpgsql as $$
begin
  if current_user in ('authenticated', 'anon') then
    -- '승인' 상태는 서버 함수(aws-request-apply)만 만든다. 콘솔이 직접 바꾸면 디스코드 승인을 건너뛸 수 있다 —
    -- Terraform 에이전트는 '승인' 상태인 신청을 그대로 집어 가 적용한다.
    if new.status = 'approved' and (tg_op = 'INSERT' or old.status is distinct from 'approved') then
      raise exception '승인은 서버를 거쳐야 합니다';
    end if;
    if tg_op = 'INSERT' then
      new.discord_message_id := null;
      new.discord_hash := null;
      new.discord_approved_at := null;
      new.discord_approver_id := null;
      new.discord_approver_name := null;
      new.discord_error := null;
    elsif (new.discord_message_id, new.discord_hash, new.discord_approved_at, new.discord_approver_id, new.discord_approver_name, new.discord_error)
       is distinct from
          (old.discord_message_id, old.discord_hash, old.discord_approved_at, old.discord_approver_id, old.discord_approver_name, old.discord_error) then
      raise exception '디스코드 승인 기록은 서버만 바꿀 수 있습니다';
    end if;
  end if;
  return new;
end $$;

create or replace trigger aws_requests_guard_discord
  before insert or update on public.aws_requests
  for each row execute function public.guard_discord_columns();
