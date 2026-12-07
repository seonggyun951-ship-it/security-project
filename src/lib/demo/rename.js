// 체험 사이트용 이름·IP 대응표 — 실제 AWS 구성(design/virtual-company.yaml과 그대로 배포된 리소스)과
// 겹치지 않는 가짜 회사 구성으로 바꾼다.
//
// 쓰는 곳: vite.config.js(체험 빌드에서 design-facts.js·rules.js를 바꿈)와 예시 데이터·AI 답을 만드는
// 스크립트. 셋이 같은 표를 써야 규칙 엔진 판정(어느 VPC·대역이 개인정보 구역인지 등)이 어긋나지 않는다.
// 앱 코드는 이 파일을 import하지 않는다 — 빌드 결과에 실제 이름이 실려 나가지 않게.
//
// 환경 이름(prod·dev·qa·db·pii)은 앱 로직의 키라 그대로 두고, 그걸 감싼 이름만 바꾼다.

// 이름: 앞이 글자·하이픈·점이 아닌 곳에서만 바꾼다(ID·다른 이름 안에 박힌 건 건드리지 않게).
// VPC 이름은 뒤에 '-default-nacl'처럼 붙어 쓰이므로 뒤의 하이픈은 허용한다.
const VPC = {
  'vpc-prod': 'core-prod-net', 'vpc-dev': 'core-dev-net', 'vpc-qa': 'core-qa-net',
  'vpc-db': 'core-db-net', 'vpc-pii': 'core-pii-net',
  'mgmt-vpc': 'ops-net', 'sandbox-vpc': 'trial-net', 'shared-svc-vpc': 'common-net',
}
const EXACT = {
  'pii-dbac-sg': 'member-dbproxy-sg', 'pii-db-sg': 'member-db-sg', 'db-sg': 'orders-db-sg',
  'prod-alb-sg': 'storefront-lb-sg', 'prod-app-sg': 'storefront-api-sg',
  'console-agent-sg': 'ops-agent-sg', 'bastion-web-sg': 'jump-host-sg',
  'console-automation-policy': 'ops-bot-policy',
  'env-prod-policy': 'team-prod-access', 'env-dev-policy': 'team-dev-access',
  'env-qa-policy': 'team-qa-access', 'env-db-policy': 'team-db-access',
}
const esc = (s) => s.replace(/[.*+?^${}()|[\]\\-]/g, '\\$&')
const byLen = (o) => Object.keys(o).sort((a, b) => b.length - a.length)
const VPC_RE = new RegExp(`(?<![\\w.-])(${byLen(VPC).map(esc).join('|')})(?![\\w.])`, 'g')
const EXACT_RE = new RegExp(`(?<![\\w.-])(${byLen(EXACT).map(esc).join('|')})(?![\\w.-])`, 'g')

// IP: 사설 대역 둘째 자리를 실제에 없는 값으로. 목적지는 원래 값들과 겹치지 않아 두 번 돌려도 같다.
// /16보다 넓은 것(10.0.0.0/8, 172.16.0.0/12 등 RFC1918 전체)은 실제 구성이 아니라 일반 범위라 그대로.
const OCT2 = { 0: 40, 1: 41, 2: 42, 3: 43, 4: 44, 10: 60, 20: 70, 32: 52, 99: 77, 101: 111, 128: 138, 153: 163 }
// 실제 공인 IP(설계 정보의 환경별 NAT 주소 등) → 문서용(RFC 5737)
const PUBLIC = { '43.201.10.21': '198.51.100.77', '43.201.10.22': '198.51.100.78', '43.201.10.23': '198.51.100.79' }
const IP_RE = /(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?(?![\d.])/g

function ip(m, a, b, c, d, len) {
  const tail = len ? `/${len}` : ''
  if (PUBLIC[`${a}.${b}.${c}.${d}`]) return PUBLIC[`${a}.${b}.${c}.${d}`] + tail
  if (len && Number(len) < 16) return m
  if (a === '10' && OCT2[b] != null) return `10.${OCT2[b]}.${c}.${d}${tail}`
  if (a === '0' && b !== '0' && OCT2[b] != null) return `0.${OCT2[b]}.${c}.${d}${tail}`   // 시험용 엉터리 값
  if (a === '172' && b === '16') return `172.24.${c}.${d}${tail}`
  if (a === '172' && b === '31') return `172.30.${c}.${d}${tail}`
  if (a === '192' && b === '168') return `10.88.${c}.${d}${tail}`
  return m
}

export function renameText(s) {
  return String(s)
    .replace(VPC_RE, (m) => VPC[m])
    .replace(EXACT_RE, (m) => EXACT[m])
    .replace(IP_RE, ip)
}

// 검사용 — 체험 결과물에 남으면 안 되는 실제 이름
export const REAL_NAMES = [...Object.keys(VPC), ...Object.keys(EXACT), ...Object.keys(PUBLIC)]
