-- 승인 화면이 신청의 변화를 그 순간 받도록 aws_requests를 실시간 대상에 넣는다.
-- (디스코드에서 승인하면 새로고침 없이 콘솔의 승인 버튼이 풀린다)
-- 받는 쪽도 읽기 권한(RLS)을 그대로 따른다 — 볼 수 없는 신청은 실시간으로도 오지 않는다.
do $$
begin
  if not exists (
    select 1 from pg_publication_tables
    where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'aws_requests'
  ) then
    alter publication supabase_realtime add table public.aws_requests;
  end if;
end $$;

select pubname, schemaname, tablename from pg_publication_tables
where pubname = 'supabase_realtime' and tablename = 'aws_requests';
