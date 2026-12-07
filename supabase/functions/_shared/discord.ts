// 디스코드 승인 — 세 함수가 같이 쓴다.
//   discord-request     승인 요청을 버튼과 함께 디스코드에 올린다
//   discord-interact    버튼 누른 것을 받아 승인 · 거절을 기록한다
//   aws-request-apply   디스코드 승인이 없으면 콘솔 승인을 거절한다
//
// 순서는 디스코드 먼저, 그다음 콘솔. 둘 다 있어야 AWS가 바뀐다 —
// 콘솔 계정 하나가 털려도, 디스코드 계정 하나가 털려도 혼자서는 적용하지 못한다.

// 디스코드 앱 정보(시크릿 세 개)를 넣기 전에는 꺼져 있다. 넣는 순간부터 강제된다.
export const discordEnabled = () =>
  !!(Deno.env.get('DISCORD_PUBLIC_KEY') && Deno.env.get('DISCORD_BOT_TOKEN') && Deno.env.get('DISCORD_CHANNEL_ID'))

// 디스코드 승인은 모든 신청에 붙는다(2026-12-07). 예전에는 최고 관리자 승인 대상만이었다.
// Terraform 에이전트가 적용하는 신청도 aws-request-apply를 거쳐야 '승인' 상태가 된다 —
// 콘솔이 직접 상태를 바꾸는 길은 DB 트리거(discord_approval.sql)가 막는다.
export const TERRAFORM_TYPES = ['vpc', 'subnet', 'ec2_instance', 'internet_gateway', 'route_table']

// 신청 내용의 지문. 디스코드에 올릴 때 적어 두고, 승인을 누를 때와 적용할 때 다시 맞춰 본다.
// 승인받은 뒤 payload를 바꿔치기하면 여기서 걸린다.
export async function requestHash(r) {
  const text = JSON.stringify([r.action, r.resource_type, r.target_id ?? null, r.title ?? null, r.payload ?? null])
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('')
}

const LABEL = {
  delete_iam_user: 'IAM 계정 삭제',
  delete_sg_rules: 'SG 규칙 삭제',
  delete_waf_rules: 'WAF 규칙 삭제',
  delete_nacl_rules: 'NACL 규칙 삭제',
  grant_env_access: '환경 권한 부여',
  revoke_env_access: '환경 권한 회수',
  apply_waf_baseline: 'WAF 기본 룰 일괄 적용',
  attach_iam_policies: 'IAM 정책 붙이기',
  detach_iam_policies: 'IAM 정책 떼기',
  create_sg: '신규 SG 생성',
  add_rules: 'SG 규칙 추가',
  create_acl: '신규 WAF 생성',
  add_waf_rules: 'WAF 규칙 추가',
  create_readonly_user: '읽기전용 계정 생성',
  create_vpc: 'VPC 생성',
  create_subnet: '서브넷 생성',
  create_ec2: 'EC2 인스턴스 생성',
  create_igw: 'Internet Gateway 생성',
  create_route_table: '라우팅 테이블 생성',
  add_nacl_rules: 'NACL 규칙 추가',
}

const ports = (r) => (r.from_port == null ? '전체 포트' : r.from_port === r.to_port ? `${r.from_port}` : `${r.from_port}-${r.to_port}`)
const proto = (r) => (r.protocol === '-1' ? '전체' : String(r.protocol || '').toUpperCase())
const dir = (r) => (r.direction === 'egress' ? '아웃바운드' : '인바운드')
const sgRule = (x) => `${dir(x)} ${proto(x)} ${ports(x)} ${x.cidr || ''}`
const naclRule = (x) => `${dir(x)} #${x.rule_no} ${x.action === 'deny' ? '거부' : '허용'} ${proto(x)} ${ports(x)} ${x.cidr || ''}`
function wafRule(x) {
  if (x.type === 'rate_limit') return `속도 제한 ${x.name}: 5분에 ${x.limit}건 넘으면 차단`
  if (x.type === 'string_match') return `문자열 차단 ${x.name}: ${x.field || ''} "${x.pattern}"`
  if (x.type === 'regex_match') return `정규식 차단 ${x.name}: ${x.field || ''} /${x.pattern}/`
  return `IP 차단 ${x.name}: ${(x.cidrs || []).join(', ')}`
}

// 승인하는 사람이 디스코드에서 읽는 내용. 반드시 DB의 신청에서 만든다 —
// 화면이 보내 준 글을 그대로 올리면, 실제 신청과 다른 내용을 보여 주고 승인받을 수 있다.
function lines(r) {
  const p = r.payload || {}
  switch (r.action) {
    case 'delete_iam_user':
      return [`삭제할 계정: ${p.user_name}`, '액세스 키 · 정책 · 그룹 소속도 함께 없어집니다']
    case 'delete_sg_rules':
      return [`대상 보안 그룹: ${p.sg_name || p.sg_id}`, ...(p.rules || []).map((x) => `삭제: ${dir(x)} ${proto(x)} ${ports(x)} ${x.cidr || ''}`)]
    case 'delete_nacl_rules':
      return [`대상 NACL: ${p.nacl_name || p.nacl_id}`, ...(p.rules || []).map((x) => `삭제: ${dir(x)} #${x.rule_no} ${x.action === 'deny' ? '거부' : '허용'} ${proto(x)} ${ports(x)} ${x.cidr || ''}`)]
    case 'delete_waf_rules':
      return [`대상 Web ACL: ${p.web_acl_name}`, `삭제할 규칙: ${(p.rule_names || []).join(', ')}`]
    case 'grant_env_access':
      return [`대상 계정: ${p.user_name}`, `환경: env-${p.environment}`, p.expires_at ? `만료: ${String(p.expires_at).slice(0, 10)}` : '만료 없음']
    case 'revoke_env_access':
      return [`대상 계정: ${p.user_name}`, `회수할 환경: env-${p.environment}`]
    case 'create_sg':
      return [`새 보안 그룹: ${p.sg_name || '-'}`, `VPC: ${p.vpc_id || '-'}`, ...(p.rules || []).map((x) => `규칙: ${sgRule(x)}`)]
    case 'add_rules':
      return (p.rules || []).map((x) => `추가: ${sgRule(x)}`)
    case 'add_nacl_rules':
      return [`대상 NACL: ${p.nacl_name || p.nacl_id}`, ...(p.rules || []).map((x) => `추가: ${naclRule(x)}`)]
    case 'create_acl':
      return [
        `적용 범위: ${p.scope === 'CLOUDFRONT' ? '글로벌 (CloudFront)' : '리전'}`,
        `관리형 규칙: ${(p.managed_rule_groups || []).join(', ') || '없음'}`,
        `기본 동작: ${p.default_action === 'block' ? '차단' : '허용'}`,
      ]
    case 'add_waf_rules':
      return (p.rules || []).map((x) => `추가: ${wafRule(x)}`)
    case 'create_readonly_user':
      return [`새 계정: ${p.user_name}`, `권한: ${p.policy_arn}`, `액세스 키: ${p.issue_key ? '발급 요청함' : '요청 안 함'}`]
    case 'create_vpc':
      return [`CIDR: ${p.cidr_block || '10.0.0.0/16'}`]
    case 'create_subnet':
      return [`VPC: ${p.vpc_id}`, `CIDR: ${p.cidr_block}`, `가용 영역: ${p.availability_zone}`, `퍼블릭 IP: ${p.public_ip ? '켬' : '끔'}`]
    case 'create_ec2':
      return [`종류: ${p.instance_type || 't3.micro'}`, `서브넷: ${p.subnet_id}`, `보안 그룹: ${(p.security_group_ids || []).join(', ')}`]
    case 'create_igw':
      return [`VPC: ${p.vpc_id}`]
    case 'create_route_table':
      return [`VPC: ${p.vpc_id}`, ...(p.routes || []).map((x) => `경로: ${x.cidr_block} → ${x.gateway_id}`), `연결 서브넷: ${(p.subnet_ids || []).join(', ')}`]
    case 'apply_waf_baseline':
      return (p.targets || []).map((t) => `${t.web_acl_name}: 추가 ${(t.add || []).join(', ') || '없음'} / 되돌림 ${(t.fix || []).join(', ') || '없음'}`)
    case 'attach_iam_policies':
      return [`대상 계정: ${p.user_name}`, ...(p.policies || []).map((x) => `붙일 정책: ${x.name} (${x.arn})`)]
    case 'detach_iam_policies':
      return [`대상 계정: ${p.user_name}`, ...(p.policies || []).map((n) => `뗄 정책: ${n}`), ...(p.inline || []).map((n) => `지울 정책(계정에 직접 쓴 것): ${n}`)]
    default:
      return [JSON.stringify(p).slice(0, 600)]
  }
}

export function describe(r) {
  const body = lines(r).join('\n').slice(0, 1300)
  return [
    `🔐 **승인 요청 — ${LABEL[r.action] || r.action}**`,
    `대상: ${r.title || r.target_id || '-'}`,
    `신청자: ${r.requester_email || '알 수 없음'}`,
    `사유: ${String(r.reason || '-').slice(0, 300)}`,
    '```',
    body.replace(/```/g, "'''"),
    '```',
    '여기서 승인한 뒤 콘솔에서 최종 승인해야 적용됩니다.',
  ].join('\n')
}

export const buttons = (id) => [{
  type: 1,
  components: [
    { type: 2, style: 3, label: '승인', custom_id: `ok:${id}` },
    { type: 2, style: 4, label: '거절', custom_id: `no:${id}` },
  ],
}]
