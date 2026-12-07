-- WAF 기본 룰.
--
-- 정해 둔 Web ACL에 반드시 있어야 하는 규칙을 한곳에 둔다. 신청은 Web ACL 하나에 규칙을 넣는 일이라
-- Web ACL이 늘면 누가 무엇을 빠뜨렸는지 알 수 없다. 여기서는 규칙을 먼저 정하고, 그것이 없는 Web ACL을 찾아 채운다.
--
-- 이 표를 바꾸는 것만으로는 AWS가 바뀌지 않는다. 실제 반영은 일괄 적용 신청(aws_requests, action = apply_waf_baseline)이
-- 최고 관리자 승인을 받아야 일어난다. 판정(빠짐·다름)은 src/lib/wafBaseline.js 한 곳에서 한다.

create table if not exists public.waf_baseline_rules (
  id uuid primary key default gen_random_uuid(),

  -- Web ACL 안에서 쓰는 규칙 이름. rule->>'Name'과 같다. 이름으로 Web ACL의 규칙과 짝을 짓기 때문에 겹치면 안 된다.
  name text not null unique,

  -- AWS WAF 규칙 JSON 그대로(Priority 제외). AWS 형식과 다른 곳은 둘이다 — 적용할 때 AWS 형식으로 바꾼다:
  --   IP 대역은 { "IPSetReferenceStatement": { "ARN": "@ipset", "Addresses": [...] } }
  --   SearchString은 글자 그대로
  rule jsonb not null,

  -- 어느 Web ACL에 요구하는가. SELECTED면 acl_ids에 적힌 것만.
  scope text not null default 'ALL' check (scope in ('ALL', 'REGIONAL', 'CLOUDFRONT', 'SELECTED')),
  acl_ids text[] not null default '{}',

  -- 끄면 화면에는 어긋남으로 보이지만 보안 점검 결과와 알림에는 오르지 않는다(시험 중인 규칙).
  detect boolean not null default true,
  -- 끄면 기본 룰이 아니다. 지우지 않고 남겨 누가 언제 뺐는지 볼 수 있게 한다.
  enabled boolean not null default true,

  note text,
  created_by uuid,
  created_by_email text,
  created_at timestamptz not null default now(),
  updated_at timestamptz,
  updated_by_email text,

  constraint waf_baseline_name_matches check (rule ->> 'Name' = name)
);

alter table public.waf_baseline_rules enable row level security;

-- 읽기는 로그인한 사람 모두. WAF 신청 화면이 "이 규칙은 기본 룰이라 지울 수 없다"를 알려 주려면 신청자도 읽어야 한다.
-- 담긴 것은 차단 규칙의 정의뿐이고 계정·주소 같은 것은 없다.
drop policy if exists waf_baseline_read on public.waf_baseline_rules;
create policy waf_baseline_read on public.waf_baseline_rules
  for select to authenticated using (true);

-- 쓰기는 관리자만. 지우는 정책은 두지 않는다 — 빼려면 enabled를 끈다.
drop policy if exists waf_baseline_insert on public.waf_baseline_rules;
create policy waf_baseline_insert on public.waf_baseline_rules
  for insert to authenticated
  with check (exists (select 1 from public.admins a where a.user_id = auth.uid()));

drop policy if exists waf_baseline_update on public.waf_baseline_rules;
create policy waf_baseline_update on public.waf_baseline_rules
  for update to authenticated
  using (exists (select 1 from public.admins a where a.user_id = auth.uid()))
  with check (exists (select 1 from public.admins a where a.user_id = auth.uid()));

comment on table public.waf_baseline_rules is
  'WAF 기본 룰. 정해 둔 Web ACL에 반드시 있어야 하는 규칙. 실제 반영은 apply_waf_baseline 신청이 승인되어야 일어난다.';
