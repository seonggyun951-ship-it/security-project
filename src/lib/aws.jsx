// AWS 자동화 신청/승인 공통 모듈 — 신청자 페이지와 승인자 페이지가 함께 사용
import { useState } from 'react'
import { elapsedLabel, isAged } from './date'
import { summarizePayload } from './discord'
import { checkRequest, ENVIRONMENTS, envMeta, envNeedsSuper } from './rules'
import { describeRule } from './wafBaseline'
import ExplainPanel from '../components/ExplainPanel'
import { DEMO } from './demo/mode'

export const RESOURCE_META = {
  security_group:   { label: 'Security Group' },
  waf_web_acl:      { label: 'WAF Web ACL' },
  iam_role:         { label: 'IAM Role' },
  iam_policy:       { label: 'IAM Policy' },
  iam_user:         { label: 'IAM 읽기전용 계정' },
  vpc:              { label: 'VPC' },
  subnet:           { label: '서브넷' },
  ec2_instance:     { label: 'EC2 인스턴스' },
  internet_gateway: { label: 'Internet Gateway' },
  route_table:      { label: '라우팅 테이블' },
  network_acl:      { label: '네트워크 ACL' },
  env_access:       { label: '환경 접근 권한' },
  iam_access:       { label: 'IAM 정책 연결' },
  firewall_baseline: { label: '보안 그룹 · NACL' },
}

// 환경 정의는 rules.js에 있다 (Node에서도 읽어야 해서).
// 이 파일 안에서도 쓰므로 가져와서 다시 내보낸다 —
// `export ... from`만 쓰면 재수출은 되지만 이 파일 안에서는 쓸 수 없다.
export { ENVIRONMENTS, envMeta, envNeedsSuper }

export const ACTION_LABEL = {
  create_sg:            '신규 SG 생성',
  add_rules:            'SG 규칙 추가',
  create_acl:           '신규 WAF 생성',
  add_waf_rules:        'WAF 규칙 추가',
  apply_waf_baseline:   'WAF 기본 룰 일괄 적용',
  apply_fw_baseline:    '방화벽 기본 룰 일괄 조치',
  create_readonly_user: '읽기전용 계정 생성',
  create_vpc:           'VPC 생성',
  create_subnet:        '서브넷 생성',
  create_ec2:           'EC2 인스턴스 생성',
  create_igw:           'Internet Gateway 생성',
  create_route_table:   '라우팅 테이블 생성',
  add_nacl_rules:       'NACL 규칙 추가',
  delete_iam_user:      'IAM 계정 삭제',
  delete_sg_rules:      'SG 규칙 삭제',
  delete_waf_rules:     'WAF 규칙 삭제',
  delete_nacl_rules:    'NACL 규칙 삭제',
  grant_env_access:     '환경 권한 부여',
  revoke_env_access:    '환경 권한 회수',
  attach_iam_policies:  'IAM 정책 붙이기',
  detach_iam_policies:  'IAM 정책 떼기',
}

// NACL 규칙 표시용
export const NACL_PROTOCOLS = [
  { value: 'tcp', label: 'TCP' },
  { value: 'udp', label: 'UDP' },
  { value: 'icmp', label: 'ICMP' },
  { value: '-1', label: '전체' },
]

// 되돌릴 수 없어 최고 관리자 승인을 반드시 거치는 액션.
// NACL 규칙 삭제도 여기 넣는다 — 허용 규칙을 지우면 그 서브넷 통신이 즉시 끊긴다.
export const DELETE_ACTIONS = ['delete_iam_user', 'delete_sg_rules', 'delete_waf_rules', 'delete_nacl_rules']
export const isDeleteAction = (a) => DELETE_ACTIONS.includes(a)

// 2차 승인(최고 관리자)까지 거치는 신청인지.
// 삭제 전부와, prod·db 환경 권한을 새로 주는 경우, WAF 기본 룰 일괄 적용이 해당한다
// (일괄 적용은 모든 Web ACL에 한꺼번에 걸린다).
// 실제 강제는 Edge Function이 하고 이건 화면 표시용이다.
export function needsSuperApproval(r) {
  if (isDeleteAction(r.action)) return true
  if (r.action === 'apply_waf_baseline' || r.action === 'apply_fw_baseline') return true
  // IAM 관리 화면의 정책 붙이기 · 떼기는 전부 최고 관리자가 승인한다
  if (r.action === 'attach_iam_policies' || r.action === 'detach_iam_policies') return true
  return r.action === 'grant_env_access' && envNeedsSuper(r.payload?.environment)
}

// 2차 승인까지 끝나면 무슨 일이 일어나는지 — 승인 버튼과 안내 문구에 붙이는 말
export function superVerb(action) {
  if (isDeleteAction(action)) return '삭제'
  if (['apply_waf_baseline', 'apply_fw_baseline', 'attach_iam_policies', 'detach_iam_policies'].includes(action)) return '적용'
  return '부여'
}

// 한 번에 승인에서 빼는 신청과 그 이유. null이면 함께 승인할 수 있다.
//   삭제          되돌릴 수 없다 — 한 건씩 보고 누르게 한다
//   2단계 승인    prod·db 권한처럼 최고 관리자까지 가는 것
//   IAM 계정 생성  승인하면서 액세스 키 발급 여부를 정하고, 발급되면 비밀 키를 그 자리에서 한 번만 보여준다
export function bulkBlockReason(r) {
  if (r.status !== 'pending') return '대기 중인 신청만 함께 승인할 수 있습니다'
  if ((r.discord_message_id || r.discord_error) && !r.discord_approved_at) return '디스코드에서 먼저 승인해야 합니다'
  if (isDeleteAction(r.action)) return '삭제는 되돌릴 수 없어 하나씩 승인합니다'
  if (needsSuperApproval(r)) return '2단계 승인 대상이라 하나씩 승인합니다'
  if (r.resource_type === 'iam_user') return '액세스 키 발급 여부를 정해야 해서 하나씩 승인합니다'
  return null
}

// 배포된 IAM 정책이 딱 이 두 관리형 정책으로만 AttachUserPolicy 하도록 제한되어 있음
export const IAM_READONLY_POLICIES = [
  { arn: 'arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess', label: 'S3 읽기 전용' },
  { arn: 'arn:aws:iam::aws:policy/ReadOnlyAccess', label: '전체 서비스 읽기 전용 (ReadOnlyAccess)' },
]

export const REQ_STATUS_META = {
  // 색은 index.css의 토큰을 그대로 쓴다. 팔레트를 바꿀 때 CSS 한 곳만 고치면 되도록.
  // bg는 옅은 배경 — 진한 배경에 흰 글씨로 하면 목록에서 칩만 튀어 시끄럽다.
  pending:        { label: '대기중', color: 'var(--wait)',     bg: 'var(--wait-bg)' },
  awaiting_super: { label: '최고관리자 대기', color: 'var(--super)', bg: 'var(--super-bg)' },
  approved:       { label: '승인 처리중', color: 'var(--accent)', bg: 'var(--accent-soft)' },
  applied:        { label: '적용 완료', color: 'var(--done)',   bg: 'var(--done-bg)' },
  rejected:       { label: '거절됨', color: 'var(--off)',       bg: 'var(--off-bg)' },
  failed:         { label: '적용 실패', color: 'var(--fail)',   bg: 'var(--fail-bg)' },
  cancelled:      { label: '신청 취소', color: 'var(--ink-3)',  bg: 'var(--soft)' },
}

// WAF 신규 생성 시 선택 가능한 AWS 관리형 규칙 그룹
export const WAF_MANAGED_RULE_GROUPS = [
  { name: 'AWSManagedRulesCommonRuleSet',          label: '공통 규칙 (Common)' },
  { name: 'AWSManagedRulesKnownBadInputsRuleSet',  label: '알려진 악성 입력' },
  { name: 'AWSManagedRulesSQLiRuleSet',            label: 'SQL 인젝션' },
  { name: 'AWSManagedRulesAmazonIpReputationList', label: 'IP 평판 목록' },
  { name: 'AWSManagedRulesLinuxRuleSet',           label: 'Linux OS' },
]

// ---- SG 규칙 헬퍼 ----
export const emptyRule = () => ({ direction: 'ingress', protocol: 'tcp', port: '', cidr: '' })

// "22" -> {from:22,to:22} / "1000-2000" -> {from:1000,to:2000} / "" -> {from:null,to:null}(전체)
export function parsePortRange(str) {
  const s = (str || '').trim()
  if (!s) return { from_port: null, to_port: null }
  const [a, b] = s.split('-').map((v) => v.trim())
  const from = Number(a)
  const to = b ? Number(b) : from
  return { from_port: from, to_port: to }
}

// CIDR에 마스크(/)가 없으면 단일 IP로 보고 /32를 붙임. 이미 있으면 그대로.
export function normalizeCidr(str) {
  const s = (str || '').trim()
  if (!s || s.includes('/')) return s
  return `${s}/32`
}

export function sgRuleLabel(r) {
  const port = r.from_port ? `${r.from_port}${r.to_port && r.to_port != r.from_port ? '-' + r.to_port : ''}` : '전체'
  const dir = r.direction === 'ingress' ? '인바운드' : '아웃바운드'
  return `${dir} ${r.protocol}:${port} ↔ ${r.cidr}`
}

// NACL은 SG와 달리 규칙 번호와 허용/거부가 있다. 번호가 낮은 것부터 먼저 맞는
// 하나만 적용되므로 번호를 맨 앞에 둔다 — 순서가 곧 의미다.
export function naclRuleLabel(r) {
  const port = r.protocol === '-1' ? '전체'
    : `${r.from_port ?? 0}${r.to_port != null && r.to_port !== r.from_port ? '-' + r.to_port : ''}`
  const dir = r.direction === 'ingress' ? '인바운드' : '아웃바운드'
  const act = r.action === 'deny' ? '거부' : '허용'
  return `#${r.rule_no} ${dir} ${act} ${r.protocol}:${port} ↔ ${r.cidr}`
}

// ---- WAF 규칙 헬퍼 ----
// 패턴 매칭 검사 대상
export const WAF_FIELDS = [
  { key: 'uri_path', label: 'URI 경로' },
  { key: 'query_string', label: '쿼리스트링' },
  { key: 'header', label: '헤더' },
  { key: 'body', label: '본문' },
]
// 문자열 매칭 위치 조건
export const WAF_POSITIONS = [
  { key: 'CONTAINS', label: '포함' },
  { key: 'STARTS_WITH', label: '시작' },
  { key: 'ENDS_WITH', label: '끝' },
  { key: 'EXACTLY', label: '정확히 일치' },
]
const wafFieldLabel = (k) => WAF_FIELDS.find((f) => f.key === k)?.label || k
const wafPosLabel = (k) => WAF_POSITIONS.find((p) => p.key === k)?.label || k

export const emptyWafRule = () => ({
  type: 'ip_block', name: '', cidrs: '', limit: '2000',
  field: 'uri_path', position: 'CONTAINS', header_name: '', pattern: '',
})

export function wafRuleLabel(r) {
  const target = `${wafFieldLabel(r.field)}${r.field === 'header' && r.header_name ? `(${r.header_name})` : ''}`
  if (r.type === 'rate_limit') return `속도제한 ${r.name}: ${r.limit}건/5분 초과 차단`
  if (r.type === 'string_match') return `문자열차단 ${r.name}: ${target} ${wafPosLabel(r.position)} "${r.pattern}"`
  if (r.type === 'regex_match') return `정규식차단 ${r.name}: ${target} =~ /${r.pattern}/`
  return `IP차단 ${r.name}: ${(r.cidrs || []).join(', ')}`
}

// ---- 신청 표시 헬퍼 ----
export function reqTitle(r) {
  const action = ACTION_LABEL[r.action] || r.action
  const name = r.title || r.target_id || ''
  const created = r.result?.created_id || r.result?.web_acl_id
  return `${action}: ${name}${created ? ` (${created})` : ''}`
}

export function reqDetailLines(r) {
  const p = r.payload || {}
  if (r.action === 'grant_env_access' || r.action === 'revoke_env_access') {
    const env = envMeta(p.environment)
    const verb = r.action === 'grant_env_access' ? '부여' : '회수'
    // 세션 시간(키 수명)은 여기 적지 않는다. 만료일과 나란히 두면 어느 쪽이 진짜
    // 사용 기간인지 헷갈리고, 값이 Terraform에 있어 화면 문구와 어긋나기도 쉽다.
    // 만료일은 아래 '신청 정보'에 따로 표시된다.
    return [
      `대상 IAM 사용자: ${p.user_name || '-'}`,
      `환경: ${env?.label || p.environment}`,
      `이 환경에서 할 수 있는 일: ${env?.can || '-'}`,
      `그룹: env-${p.environment} (${verb})`,
      `역할: env-${p.environment}-role`,
    ]
  }
  if (r.action === 'create_sg' || r.action === 'add_rules') {
    return (p.rules || []).map(sgRuleLabel)
  }
  if (r.action === 'create_acl') {
    const names = (p.managed_rule_groups || []).map((n) => {
      const g = WAF_MANAGED_RULE_GROUPS.find((x) => x.name === n)
      return g ? g.label : n
    })
    return [
      `적용 범위: ${p.scope === 'CLOUDFRONT' ? '글로벌 (CloudFront)' : '리전'}`,
      `관리형 규칙: ${names.join(', ') || '없음'}`,
      `기본 액션: ${p.default_action === 'block' ? '차단' : '허용'}`,
    ]
  }
  if (r.action === 'add_waf_rules') {
    return (p.rules || []).map(wafRuleLabel)
  }
  if (r.action === 'apply_waf_baseline') {
    return [
      ...(p.targets || []).map((t) => [
        `${t.web_acl_name} (${t.scope === 'CLOUDFRONT' ? '글로벌' : '리전'})`,
        t.add?.length ? `추가 ${t.add.join(', ')}` : '',
        t.fix?.length ? `정해 둔 대로 되돌림 ${t.fix.join(', ')}` : '',
      ].filter(Boolean).join(' — ')),
      // 이름만으로는 무엇이 들어가는지 알 수 없다 — 승인하는 사람이 규칙 내용을 읽고 누르게 한다
      ...(p.rules || []).map((rule) => `${rule.Name}: ${describeRule(rule)}`),
    ]
  }
  if (r.action === 'apply_fw_baseline') {
    return (p.targets || []).flatMap((t) => [
      ...(t.revoke || []).map((i) => `${t.resource_name} — 허용 제거: ${i.label} (${(i.rules || []).join(', ')})`),
      ...(t.add || []).map((i) => `${t.resource_name} — 거부 추가: ${i.label} (${(i.rules || []).join(', ')})`),
    ])
  }
  if (r.action === 'create_readonly_user') {
    const policy = IAM_READONLY_POLICIES.find((x) => x.arn === p.policy_arn)
    return [
      `계정: ${p.user_name}`,
      `권한: ${policy ? policy.label : p.policy_arn}`,
      `액세스 키: ${p.issue_key ? '발급 요청함' : '요청 안 함 (콘솔 로그인만)'}`,
    ]
  }
  if (r.action === 'create_vpc') {
    return [`CIDR: ${p.cidr_block || '10.0.0.0/16'}`, `DNS 호스트네임: ${p.dns_hostnames !== false ? 'ON' : 'OFF'}`]
  }
  if (r.action === 'create_subnet') {
    return [`VPC: ${p.vpc_id}`, `CIDR: ${p.cidr_block}`, `AZ: ${p.availability_zone}`, `퍼블릭 IP: ${p.public_ip ? 'ON' : 'OFF'}`]
  }
  if (r.action === 'create_ec2') {
    return [`타입: ${p.instance_type || 't3.micro'}`, `서브넷: ${p.subnet_id}`, `SG: ${(p.security_group_ids || []).join(', ')}`]
  }
  if (r.action === 'create_igw') {
    return [`VPC: ${p.vpc_id}`]
  }
  if (r.action === 'delete_iam_user') {
    return [`삭제 대상 계정: ${p.user_name}`, '연결된 액세스 키와 정책도 함께 제거됩니다']
  }
  if (r.action === 'attach_iam_policies') {
    return [`대상 IAM 사용자: ${p.user_name || '-'}`, ...(p.policies || []).map((x) => `붙일 정책: ${x.name} (${x.arn})`)]
  }
  if (r.action === 'detach_iam_policies') {
    return [
      `대상 IAM 사용자: ${p.user_name || '-'}`,
      ...(p.policies || []).map((n) => `뗄 정책: ${n}`),
      ...(p.inline || []).map((n) => `지울 정책(계정에 직접 쓴 것): ${n}`),
    ]
  }
  if (r.action === 'delete_sg_rules') {
    return [`대상 SG: ${p.sg_name || p.sg_id}`, ...(p.rules || []).map(sgRuleLabel)]
  }
  if (r.action === 'delete_waf_rules') {
    return [
      `대상 Web ACL: ${p.web_acl_name}`,
      `적용 범위: ${p.scope === 'CLOUDFRONT' ? '글로벌 (CloudFront)' : '리전'}`,
      `삭제할 규칙: ${(p.rule_names || []).join(', ')}`,
    ]
  }
  if (r.action === 'create_route_table') {
    const routes = (p.routes || []).map((rt) => `${rt.cidr_block} → ${rt.gateway_id}`)
    return [`VPC: ${p.vpc_id}`, ...routes, `연결 서브넷: ${(p.subnet_ids || []).join(', ')}`]
  }
  if (r.action === 'add_nacl_rules' || r.action === 'delete_nacl_rules') {
    return [`대상 NACL: ${p.nacl_name || p.nacl_id}`, ...(p.rules || []).map(naclRuleLabel)]
  }
  return []
}

// 목록에서 눈에 띄어야 하는 신청인지. 행 왼쪽 색 띠로 표시한다.
//   위험 — 되돌릴 수 없거나, 규칙 엔진이 짚은 것
//   지연 — 오래 방치된 것
//
// 판정은 신청 점검과 같은 엔진(rules.js)에 맡긴다.
// 예전에는 여기서 따로 "cidr이 0.0.0.0/0이면 위험"만 봤는데, 이제 위험한 전체 개방은
// 접수 자체가 안 되므로 그 조건으로는 웹 포트(80/443)만 걸렸다. 정작 관리자가 봐야 할
// 사내망 SSH 같은 신청은 아무 표시도 없었다.
export function reqRisk(r) {
  if (isDeleteAction(r.action)) return 'risk'

  const check = checkRequest(r.action, r.payload)
  if (check && check.verdict !== 'pass') return 'risk'

  // 접수 시점에 저장해 둔 점검 결과 (엔진이 지금 다루지 않는 종류의 신청 대비)
  if ((r.payload?.check || []).length > 0) return 'risk'

  if (isAged(r.requested_at)) return 'aged'
  return null
}

// 승인 전에 관리자가 알아야 할 점. 신청을 막지는 않고 판단 재료만 제공한다.
export function reqWarnings(r) {
  const p = r.payload || {}
  const out = []

  if (isDeleteAction(r.action)) {
    out.push('삭제 신청입니다. 되돌릴 수 없으며 최고 관리자 승인이 필요합니다.')
    if (r.action === 'delete_waf_rules') {
      out.push('차단 규칙을 제거하는 작업이라 보안이 느슨해집니다.')
    }
    if (r.action === 'delete_nacl_rules') {
      out.push('NACL은 서브넷 전체에 걸립니다. 허용 규칙을 지우면 그 서브넷의 통신이 즉시 끊깁니다.')
    }
  }

  // NACL은 스테이트리스라 규칙 하나가 응답 트래픽까지 좌우한다. 승인 전에 짚어준다.
  if (r.action === 'add_nacl_rules') {
    out.push('NACL은 SG와 달리 스테이트리스입니다. 응답이 돌아올 임시 포트(1024-65535)가 막혀 있으면 나가는 통신도 먹통이 됩니다.')
    out.push('규칙 번호가 낮은 것부터 먼저 맞는 하나만 적용됩니다. 기존 규칙 사이 어디에 끼는지 확인해주세요.')
  }

  if (r.action === 'grant_env_access') {
    const env = envMeta(p.environment)
    if (env?.needsSuper) {
      out.push(`${env.label} 권한입니다. 최고 관리자 승인까지 받아야 부여됩니다.`)
    }
    if (p.environment === 'db') {
      out.push('개인정보 환경입니다. 꼭 필요한 사람인지 확인하고 승인해주세요.')
    }
    if (p.environment === 'dev') {
      out.push('dev 환경은 생성·수정·삭제가 모두 가능합니다.')
    }
  }

  if (r.action === 'attach_iam_policies') {
    out.push('계정의 권한이 늘어납니다. 최고 관리자 승인까지 받아야 붙습니다.')
  }
  if (r.action === 'detach_iam_policies') {
    out.push('이 정책으로 하던 일은 적용되는 즉시 할 수 없게 됩니다. 최고 관리자 승인까지 받아야 떼어집니다.')
    if ((p.inline || []).length > 0) out.push('계정에 직접 쓴 정책은 지우면 내용이 사라져 되돌릴 수 없습니다.')
  }

  if (r.action === 'apply_waf_baseline') {
    out.push(`Web ACL ${(p.targets || []).length}개에 한꺼번에 적용됩니다. 최고 관리자 승인이 필요합니다.`)
    out.push('기본 룰은 맨 앞 순서에 들어갑니다. 정상 요청까지 막지 않는지 적용 뒤 확인해 주세요.')
  }

  if (r.action === 'apply_fw_baseline') {
    out.push(`보안 그룹 · NACL ${(p.targets || []).length}곳이 한꺼번에 바뀝니다. 최고 관리자 승인이 필요합니다.`)
    out.push('허용 규칙을 걷어 내면 그 경로의 접속이 바로 끊깁니다. 쓰고 있는 경로가 아닌지 확인해 주세요.')
  }

  if (r.action === 'create_acl' && p.default_action !== 'block') {
    const n = (p.managed_rule_groups || []).length
    out.push(
      n === 0
        ? '기본 허용 + 규칙 없음 — 아무 요청도 차단하지 않는 Web ACL입니다.'
        : `기본 허용 규칙입니다 — 선택한 관리형 규칙 ${n}개에 걸리는 요청만 차단됩니다.`
    )
  }

  // 신청 접수 때 규칙 엔진이 남긴 것.
  // 위험한 신청은 애초에 접수되지 않으므로 여기 오는 건 '주의'뿐이다.
  // 개인정보·데이터(kind) 판정은 줄글에 섞지 않는다 — 상단 배너(reqZoneAlerts)로 따로 뺀다.
  for (const c of (p.check || [])) {
    if (c.kind === 'pii' || c.kind === 'data') continue
    out.push(`${c.title}${c.why ? ` — ${c.why}` : ''}`)
  }

  return out
}

// 개인정보·데이터 계층 판정만 뽑는다. 승인 화면이 접지 않고 맨 위에 눈에 띄게 그린다 —
// 사유만 보고 무심코 승인하는 걸 막기 위해서다.
export function reqZoneAlerts(r) {
  return (r.payload?.check || []).filter((c) => c.kind === 'pii' || c.kind === 'data')
}

// 개인정보·데이터 계층 신청 배너. 신청 카드·승인 패널 양쪽이 같은 모양으로 쓴다.
export function ZoneAlerts({ alerts = [] }) {
  if (!alerts.length) return null
  return (
    <div className="rd-zones">
      {alerts.map((c, i) => (
        <div key={i} className={`rd-zone ${c.kind === 'pii' ? 'is-pii' : 'is-data'}`}>
          <span className="ic">{c.kind === 'pii' ? '🔒' : '🛡️'}</span>
          <span className="tx">
            <b>{c.kind === 'pii' ? '개인정보 DB 관련 신청' : '데이터 계층(DB) 관련 신청'}</b>
            <span className="ttl">{c.title}</span>
            {c.why && <span className="why">{c.why}</span>}
          </span>
        </div>
      ))}
    </div>
  )
}

// 승인 대기 목록 — 카드가 아니라 표로 보여준다.
//
// 관리자의 일은 '고르기'다. 카드로 쌓으면 삭제 신청도, 사흘 묵은 건도, 방금 온 건도
// 전부 같은 무게로 보여서 뭐부터 봐야 할지 알 수 없다.
// 표로 두면 열이 맞아떨어져 세로로 훑을 수 있고, 왼쪽 색 띠로 위험·지연이 먼저 눈에 걸린다.
// 처리 버튼은 표에 두지 않는다.
// 버튼 폭이 신청 종류마다 달라(삭제·IAM은 버튼이 둘셋) 열 폭을 맞출 수 없고,
// 넘치면 가로 스크롤이 생긴다. 처리는 행을 골라 오른쪽 검토 패널에서 한다.
//
// checked/onCheck를 넘기면 맨 앞에 체크박스 열이 생긴다(관리자 승인 화면의 한 번에 승인).
// 함께 승인할 수 없는 신청은 체크를 막고 '개별 승인'으로 표시한다 — 이유는 bulkBlockReason.
export function ReqTable({ requests, onOpen, selectedId, checked, onCheck, onCheckAll }) {
  const checkable = !!onCheck
  const able = checkable ? requests.filter((r) => !bulkBlockReason(r)) : []
  const pickedCount = checkable ? able.filter((r) => checked?.has(r.id)).length : 0
  return (
    <div className="rt-scroll">
      <table className={`rt ${checkable ? 'has-check' : ''}`}>
        <thead>
          <tr>
            {checkable && (
              <th className="rt-ck">
                <input type="checkbox" title="함께 승인할 수 있는 것만 전체 선택"
                  disabled={able.length === 0}
                  checked={able.length > 0 && pickedCount === able.length}
                  // 일부만 고른 상태는 checked로 표현할 수 없어 DOM 속성으로 둔다
                  ref={(el) => { if (el) el.indeterminate = pickedCount > 0 && pickedCount < able.length }}
                  onChange={(e) => onCheckAll?.(e.target.checked ? able.map((r) => r.id) : [])} />
              </th>
            )}
            <th>상태</th><th>신청</th><th>내용</th>
            <th className="rt-right">경과</th>
          </tr>
        </thead>
        <tbody>
          {requests.map((r) => {
            const meta = REQ_STATUS_META[r.status] || { label: r.status, color: 'var(--ink-3)' }
            const risk = reqRisk(r)
            const summary = summarizePayload(r.action, r.payload)
            const blocked = checkable ? bulkBlockReason(r) : null
            const isChecked = checkable && checked?.has(r.id)

            return (
              <tr key={r.id}
                className={`${risk ? `rt-${risk}` : ''} ${onOpen ? 'rt-click' : ''} ${selectedId === r.id ? 'rt-sel' : ''} ${isChecked ? 'rt-checked' : ''}`}
                onClick={() => onOpen?.(r)}>
                {checkable && (
                  // 칸 전체를 누르기 쉽게 하되, 행을 여는 클릭으로 번지지 않게 막는다
                  <td className="rt-ck" onClick={(e) => e.stopPropagation()}>
                    <input type="checkbox" checked={!!isChecked} disabled={!!blocked}
                      title={blocked || '함께 승인할 신청으로 고르기'}
                      onChange={() => onCheck(r.id)} />
                  </td>
                )}
                <td>
                  <span className="rt-chip" style={{ background: meta.bg, color: meta.color }}>{meta.label}</span>
                  {/* 색 띠만으로는 뜻이 안 보여서 글자로도 표시한다 */}
                  {risk === 'risk' && <span className="rt-flag rt-flag-risk">검토필요</span>}
                  {risk === 'aged' && <span className="rt-flag rt-flag-aged">지연</span>}
                  {reqZoneAlerts(r).some((c) => c.kind === 'pii') && <span className="rt-flag rt-flag-pii">🔒 개인정보</span>}
                  {blocked && r.status === 'pending' && <span className="rt-flag rt-flag-solo" title={blocked}>개별 승인</span>}
                </td>
                <td>
                  <div className="rt-title">{ACTION_LABEL[r.action] || r.action} · {r.title || r.target_id || ''}</div>
                  <div className="rt-who">
                    {r.requester_email || '알 수 없음'}
                    {r.first_approver_email && ` · 1차 ${r.first_approver_email}`}
                  </div>
                </td>
                <td className="rt-val">{summary || '—'}</td>
                <td className={`rt-age ${isAged(r.requested_at) ? 'is-aged' : ''}`}>
                  {elapsedLabel(r.requested_at)}
                </td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

// 오른쪽에 상주하는 검토 패널.
//
// 목록을 덮지 않고 옆에 나란히 있어서, 고르고 판단하고 다음으로 넘어가는 흐름이 끊기지 않는다.
// 줄글이 아니라 항목별 서식으로 묶어 편지 본문처럼 읽히지 않게 한다.
export function ReqDrawer({ r, busyId, onApprove, onReject, onClose, onDiscord, isSuper = false }) {
  // 상주형 패널 — 아무것도 고르지 않았을 때도 자리를 지킨다.
  if (!r) {
    return (
      <aside className="rv rv-empty">
        <div>목록에서 신청을 선택하면<br />여기에 상세가 표시됩니다.</div>
      </aside>
    )
  }
  const meta = REQ_STATUS_META[r.status] || { label: r.status, color: 'var(--ink-3)' }
  const detail = reqDetailLines(r)
  const warnings = reqWarnings(r)
  const busy = busyId === r.id
  const isDelete = isDeleteAction(r.action)
  const actionable = r.status === 'pending' || (needsSuperApproval(r) && r.status === 'awaiting_super')
  // 디스코드 먼저, 그다음 콘솔 — 모든 신청이 대상이다. 디스코드에 승인 요청이 올라가 있고 아직 승인 전이면 콘솔 승인을 잠근다.
  // (잠그지 않아도 서버가 거절한다. 여기는 눌러 보기 전에 알려 주는 것이다)
  const waitDiscord = !!r.discord_message_id && !r.discord_approved_at
  // 디스코드에 올리지 못한 신청 — 이유를 보여 주고 다시 보내게 한다
  const failDiscord = !r.discord_message_id && !!r.discord_error

  return (
      <aside className="rv">
        <div className="rd-head">
          <div style={{ flex: 1, minWidth: 0 }}>
            <span className="rt-chip" style={{ background: meta.bg, color: meta.color }}>{meta.label}</span>
            <div className="rd-title">{ACTION_LABEL[r.action] || r.action}</div>
            <div className="rd-sub">{r.title || r.target_id || ''}</div>
          </div>
          <button className="rd-x" onClick={onClose} aria-label="선택 해제">✕</button>
        </div>

        {/* 줄글로 나열하지 않고 항목별 서식으로 묶는다 — 편지 본문이 아니라 결재 양식으로 읽히게 */}
        <div className="rd-body">
          {/* 개인정보·데이터 계층 신청이면 맨 위에 안 접히고 뜬다. 승인 전 반드시 보게 */}
          <ZoneAlerts alerts={reqZoneAlerts(r)} />
          {warnings.map((w, i) => <div key={i} className="ac-req-warn">⚠️ {w}</div>)}

          {detail.length > 0 && (
            <div className="rd-fs">
              <div className="rd-fst">신청 내용</div>
              {detail.map((line, i) => <div key={i} className="rd-fline">{line}</div>)}
            </div>
          )}

          <div className="rd-fs">
            <div className="rd-fst">신청 정보</div>
            <div className="rd-kv"><span className="rd-k">신청자</span><span className="rd-v">{r.requester_email || '알 수 없음'}</span></div>
            {r.reason && <div className="rd-kv"><span className="rd-k">사유</span><span className="rd-v">{r.reason}</span></div>}
            {r.first_approver_email && (
              <div className="rd-kv"><span className="rd-k">1차 승인</span><span className="rd-v">{r.first_approver_email}</span></div>
            )}
            {(r.discord_approved_at || waitDiscord || failDiscord) && (
              <div className="rd-kv">
                <span className="rd-k">디스코드</span>
                <span className="rd-v">
                  {r.discord_approved_at
                    ? `승인 — ${r.discord_approver_name || ''} · ${new Date(r.discord_approved_at).toLocaleString('ko-KR')}`
                    : failDiscord ? `보내지 못함 — ${r.discord_error}` : '승인 대기 중'}
                </span>
              </div>
            )}
            <div className="rd-kv">
              <span className="rd-k">신청</span>
              <span className="rd-v">{new Date(r.requested_at).toLocaleString('ko-KR')} · {elapsedLabel(r.requested_at)} 전</span>
            </div>
            {r.payload?.expires_at && (
              <div className="rd-kv"><span className="rd-k">만료</span><span className="rd-v">{new Date(r.payload.expires_at).toLocaleDateString('ko-KR')}</span></div>
            )}
            {r.result?.created_id && (
              <div className="rd-kv"><span className="rd-k">생성 ID</span><span className="rd-v">{r.result.created_id}</span></div>
            )}
          </div>

          {r.error_message && (
            <div className={r.status === 'cancelled' ? 'rd-fline' : 'ac-req-error'}>
              {r.status === 'rejected' ? '거부 사유: ' : r.status === 'cancelled' ? '취소 사유: ' : ''}{r.error_message}
            </div>
          )}

          {/* 판정 근거를 자연어로. 누를 때만 부른다 — 목록을 넘길 때마다 부르면 호출 한도가 금방 찬다.
              key에 신청 id를 준다. 없으면 다른 신청을 눌러도 같은 컴포넌트가 재사용돼
              먼저 만든 설명이 그대로 남는다. */}
          <ExplainPanel key={r.id} request={r} />
        </div>

        {actionable && onApprove && (
          <div className="rd-foot">
            {waitDiscord || failDiscord ? (
              <>
                <span className="rt-hold" style={{ flex: 1 }}>{failDiscord ? '디스코드로 승인 요청을 보내지 못했습니다.' : '디스코드에서 먼저 승인해야 합니다.'}</span>
                {onDiscord && <button className="ac-btn ac-btn-secondary" disabled={busy} onClick={() => onDiscord(r.id)}>디스코드로 다시 보내기</button>}
              </>
            ) : isDelete ? (
              isSuper ? (
                <button className="ac-btn ac-btn-danger" style={{ flex: 1 }} disabled={busy} onClick={() => onApprove(r.id)}>
                  {busy ? '처리 중...' : r.status === 'awaiting_super' ? '최종 승인 후 삭제' : '승인 후 삭제'}
                </button>
              ) : r.status === 'awaiting_super' ? (
                <span className="rt-hold" style={{ flex: 1 }}>최고 관리자 승인을 기다리는 중입니다.</span>
              ) : (
                <button className="ac-btn" style={{ flex: 1 }} disabled={busy} onClick={() => onApprove(r.id)}>
                  {busy ? '처리 중...' : '1차 승인'}
                </button>
              )
            ) : needsSuperApproval(r) ? (
              // prod·db 환경 권한 부여, WAF 기본 룰 일괄 적용 — 삭제와 같은 2단계 승인을 거친다
              isSuper ? (
                <button className="ac-btn" style={{ flex: 1 }} disabled={busy} onClick={() => onApprove(r.id)}>
                  {busy ? '처리 중...' : `${r.status === 'awaiting_super' ? '최종 승인' : '승인'} 후 ${superVerb(r.action)}`}
                </button>
              ) : r.status === 'awaiting_super' ? (
                <span className="rt-hold" style={{ flex: 1 }}>최고 관리자 승인을 기다리는 중입니다.</span>
              ) : (
                <button className="ac-btn" style={{ flex: 1 }} disabled={busy} onClick={() => onApprove(r.id)}>
                  {busy ? '처리 중...' : '1차 승인'}
                </button>
              )
            ) : r.resource_type === 'iam_user' ? (
              <>
                <button className="ac-btn" style={{ flex: 1 }} disabled={busy}
                  onClick={() => onApprove(r.id, { issueKey: !!r.payload?.issue_key })}>
                  {busy ? '처리 중...' : `승인 (${r.payload?.issue_key ? '키 발급' : '키 없이'})`}
                </button>
                <button className="ac-btn ac-btn-secondary" disabled={busy}
                  onClick={() => onApprove(r.id, { issueKey: !r.payload?.issue_key })}>
                  {r.payload?.issue_key ? '키 없이' : '키 발급'}
                </button>
              </>
            ) : (
              <button className="ac-btn" style={{ flex: 1 }} disabled={busy} onClick={() => onApprove(r.id)}>
                {busy ? '처리 중...' : '승인'}
              </button>
            )}
            <button className="ac-btn ac-btn-secondary" disabled={busy} onClick={() => onReject(r.id)}>거절</button>
          </div>
        )}

        {/* 이력에서 지우는 버튼은 두지 않는다 — 승인 이력은 감사 자료라 남아야 한다.
            취소는 status를 'cancelled'로 바꿀 뿐 행은 남는다. */}
      </aside>
  )
}

// 한 번에 승인 — 고른 신청을 한 패널에 쌓아 보여준다.
//
// 승인 버튼이 하나라 하나씩 열어볼 때보다 덜 보고 누르기 쉽다. 그래서 카드마다
// 개인정보 배너·주의·신청 내용·사유를 접지 않고 다 펼친다.
// 판정 설명(AI)만 '모두 설명 보기'로 부른다 — 한 건에 수 초가 걸리고 호출 한도를 쓴다.
export function BulkPanel({ requests, busyId, busy, onApprove, onUncheck, onClear }) {
  const [explainAll, setExplainAll] = useState(0)
  const hasPii = requests.some((r) => reqZoneAlerts(r).some((c) => c.kind === 'pii'))
  return (
    <aside className="rv">
      <div className="rd-head">
        <div style={{ flex: 1, minWidth: 0 }}>
          {hasPii && <span className="rt-chip bk-pii">🔒 개인정보 포함</span>}
          <div className="rd-title">선택한 신청 {requests.length}건</div>
          <div className="rd-sub">고른 신청을 한 번에 승인합니다. 하나씩 순서대로 처리합니다.</div>
        </div>
        <button className="rd-x" onClick={onClear} aria-label="선택 해제" disabled={busy}>✕</button>
      </div>

      <div className="rd-body">
        {/* 체험 사이트엔 신청 설명이 없다(ExplainPanel이 감춘다) — 한꺼번에 여는 버튼도 같이 */}
        {!DEMO && <div className="bk-explain">
          <span>판정 설명</span>
          <button className="ac-btn ac-btn-secondary" disabled={busy}
            // 이미 연 설명은 그대로 두고 아직 안 연 것만 시작한다(ExplainPanel이 idle일 때만 반응)
            onClick={() => setExplainAll((n) => n + 1)}>모두 설명 보기</button>
        </div>}

        {requests.map((r) => {
          const detail = reqDetailLines(r)
          const warnings = reqWarnings(r)
          return (
            <div key={r.id} className={`bk-card ${busyId === r.id ? 'is-busy' : ''}`}>
              <div className="bk-card-h">
                <span className="bk-name">{r.title || r.target_id || ''}</span>
                <span className="bk-kind">{ACTION_LABEL[r.action] || r.action}</span>
                {busyId === r.id
                  ? <span className="bk-doing">처리 중…</span>
                  : <button className="rd-x" disabled={busy} title="선택에서 빼기" onClick={() => onUncheck(r.id)}>✕</button>}
              </div>
              <div className="bk-card-b">
                <ZoneAlerts alerts={reqZoneAlerts(r)} />
                {warnings.map((w, i) => <div key={i} className="ac-req-warn">⚠️ {w}</div>)}
                {detail.map((line, i) => <div key={i} className="rd-fline">{line}</div>)}
                <div className="rd-kv"><span className="rd-k">신청자</span><span className="rd-v">{r.requester_email || '알 수 없음'}</span></div>
                {r.reason && <div className="rd-kv"><span className="rd-k">사유</span><span className="rd-v">{r.reason}</span></div>}
                <ExplainPanel key={r.id} request={r} trigger={explainAll} />
              </div>
            </div>
          )
        })}
      </div>

      <div className="rd-foot">
        <button className="ac-btn ac-btn-secondary" disabled={busy} onClick={onClear}>선택 해제</button>
        <button className="ac-btn" style={{ flex: 1 }} disabled={busy} onClick={onApprove}>
          {busy ? '처리 중...' : `${requests.length}건 승인`}
        </button>
      </div>
    </aside>
  )
}

// 한 번에 승인한 뒤의 건별 결과. 알림창을 건마다 띄우지 않고 여기 모아 보여준다.
export function BulkResult({ results, onClose }) {
  const failed = results.filter((x) => !x.ok).length
  return (
    <aside className="rv">
      <div className="rd-head">
        <div style={{ flex: 1, minWidth: 0 }}>
          <div className="rd-title">처리 결과</div>
          <div className="rd-sub">
            {results.length}건 중 {results.length - failed}건 승인{failed > 0 ? ` · ${failed}건 실패` : ''}
          </div>
        </div>
        <button className="rd-x" onClick={onClose} aria-label="닫기">✕</button>
      </div>
      <div className="rd-body">
        {results.map((x) => (
          <div key={x.id} className={`bk-res ${x.ok ? 'is-ok' : 'is-fail'}`}>
            <span className="bk-res-i">{x.ok ? '✓' : '✕'}</span>
            <span>
              <b>{x.title}</b> <span className="bk-kind">{x.label}</span>
              <span className="bk-res-m">{x.message}</span>
            </span>
          </div>
        ))}
        {failed > 0 && (
          <p className="bk-res-note">실패 원인은 위에 적었습니다. AWS에 바로 적용하는 신청은 실패하면 '실패' 상태로 승인 이력에 남으므로, 원인을 고친 뒤 다시 신청해야 합니다.</p>
        )}
      </div>
      <div className="rd-foot">
        <button className="ac-btn ac-btn-secondary" style={{ flex: 1 }} onClick={onClose}>확인</button>
      </div>
    </aside>
  )
}

// 신청 1건 카드 — 승인자는 onApprove/onReject 전달, 신청자는 미전달(상태만 표시)
// isSuper: 최고 관리자 여부. 삭제 신청은 최고 관리자만 최종 실행할 수 있다.
export function ReqCard({ r, busyId, onApprove, onReject, isSuper = false }) {
  const meta = REQ_STATUS_META[r.status] || { label: r.status, color: 'var(--ink-3)' }
  const detail = reqDetailLines(r)
  const warnings = reqWarnings(r)
  const zoneAlerts = reqZoneAlerts(r)
  const busy = busyId === r.id
  const isDelete = isDeleteAction(r.action)
  // 삭제는 pending(신청 직후)과 awaiting_super(1차 승인됨) 두 상태에서 처리 대상이다.
  const actionable = r.status === 'pending' || (needsSuperApproval(r) && r.status === 'awaiting_super')
  return (
    <div className="ac-req">
      <div className="ac-req-top">
        <span className="ac-req-status" style={{ background: meta.color }}>{meta.label}</span>
        <span className="ac-req-title">{reqTitle(r)}</span>
      </div>
      <ZoneAlerts alerts={zoneAlerts} />
      {detail.map((line, i) => <div key={i} className="ac-req-reason">{line}</div>)}
      {warnings.map((w, i) => <div key={i} className="ac-req-warn">⚠️ {w}</div>)}
      {r.reason && <div className="ac-req-reason">사유: {r.reason}</div>}
      {r.payload?.expires_at && <div className="ac-req-meta">만료: {new Date(r.payload.expires_at).toLocaleDateString('ko-KR')}</div>}
      {r.requester_email && <div className="ac-req-meta">신청자: {r.requester_email}</div>}
      {r.first_approver_email && (
        <div className="ac-req-meta">
          1차 승인: {r.first_approver_email}
          {r.first_approved_at && ` (${new Date(r.first_approved_at).toLocaleString('ko-KR')})`}
        </div>
      )}
      {/* error_message는 거부 사유·취소 사유·실패 원인이 함께 쓰는 칸이라 상태로 구분한다. */}
      {r.status === 'cancelled' && r.error_message && (
        <div className="ac-req-reason">취소 사유: {r.error_message}</div>
      )}
      {r.status !== 'cancelled' && r.error_message && <div className="ac-req-error">{r.error_message}</div>}
      <div className="ac-req-meta">{new Date(r.requested_at).toLocaleString('ko-KR')}</div>

      {/* 삭제 신청 — 최고 관리자만 최종 실행. 일반 관리자는 1차 승인까지만 가능하다. */}
      {actionable && onApprove && isDelete && (
        <div className="ac-req-actions">
          {isSuper ? (
            <button className="ac-btn ac-btn-danger" disabled={busy} onClick={() => onApprove(r.id)}>
              {busy ? '처리 중...' : r.status === 'awaiting_super' ? '최종 승인 후 삭제' : '승인 후 삭제 (최고관리자)'}
            </button>
          ) : r.status === 'awaiting_super' ? (
            <span className="ac-req-meta">최고 관리자 승인을 기다리는 중입니다.</span>
          ) : (
            <button className="ac-btn" disabled={busy} onClick={() => onApprove(r.id)}>
              {busy ? '처리 중...' : '1차 승인'}
            </button>
          )}
          <button className="ac-btn ac-btn-secondary" disabled={busy} onClick={() => onReject(r.id)}>거절</button>
        </div>
      )}

      {/* 키 발급은 신청자가 요청한 대로를 기본(강조) 버튼으로 두되, 최종 결정은 승인자가 한다. */}
      {r.status === 'pending' && !isDelete && onApprove && r.resource_type === 'iam_user' && (
        <div className="ac-req-actions">
          {r.payload?.issue_key ? (
            <>
              <button className="ac-btn" disabled={busy} onClick={() => onApprove(r.id, { issueKey: true })}>
                {busy ? '처리 중...' : '승인 (키 발급) — 신청대로'}
              </button>
              <button className="ac-btn ac-btn-secondary" disabled={busy} onClick={() => onApprove(r.id, { issueKey: false })}>
                키 없이 승인
              </button>
            </>
          ) : (
            <>
              <button className="ac-btn" disabled={busy} onClick={() => onApprove(r.id, { issueKey: false })}>
                {busy ? '처리 중...' : '승인 (키 없이) — 신청대로'}
              </button>
              <button className="ac-btn ac-btn-secondary" disabled={busy} onClick={() => onApprove(r.id, { issueKey: true })}>
                키까지 발급해서 승인
              </button>
            </>
          )}
          <button className="ac-btn ac-btn-secondary" disabled={busy} onClick={() => onReject(r.id)}>거절</button>
        </div>
      )}
      {r.status === 'pending' && !isDelete && onApprove && r.resource_type !== 'iam_user' && (
        <div className="ac-req-actions">
          <button className="ac-btn" disabled={busy} onClick={() => onApprove(r.id)}>{busy ? '처리 중...' : '승인'}</button>
          <button className="ac-btn ac-btn-secondary" disabled={busy} onClick={() => onReject(r.id)}>거절</button>
        </div>
      )}
      {/* 실패·거절 건도 지우지 않는다. 왜 실패했는지가 남아야 다음에 같은 실수를 안 한다. */}
    </div>
  )
}
