// WAF 기본 룰 — 정해 둔 Web ACL에 반드시 있어야 하는 규칙.
//
// 관리자가 기본 룰을 정해 두면 세 군데가 같은 판정을 쓴다:
//   화면(WAF 기본 룰)   어느 Web ACL에 무엇이 빠졌는지 보여 주고 일괄 적용을 신청한다
//   점검 에이전트       빠졌거나 달라진 것을 점검 결과(scan_findings)에 올린다
//   적용 함수           승인된 일괄 적용을 실제 Web ACL에 넣는다
// 셋이 따로 판정하면 화면은 '지켜짐'인데 점검은 '위반'이라고 하는 일이 생긴다.
// 그래서 판정을 이 파일 하나에 두고 셋이 가져다 쓴다 — React도 Deno도 Node도 읽을 수 있게
// 아무것도 import하지 않는다.
//
// 기본 룰 하나는 AWS WAF 규칙 JSON 그대로 담는다(rule 칸). AWS 콘솔의 규칙 JSON 편집기와 같은 모양이라
// AWS가 지원하는 규칙은 전부 담을 수 있다. 양식은 그 JSON을 쉽게 만드는 도구일 뿐이다 —
// 양식으로 못 만드는 규칙은 JSON으로 직접 넣는다.
//
// AWS 형식과 다른 곳은 둘뿐이고, 둘 다 적용할 때(materialize) AWS 형식으로 바꾼다:
//   · IP 대역        IP 세트는 Web ACL의 범위(리전/글로벌)마다 따로 만들어야 해서 ARN을 미리 적을 수 없다.
//                    { IPSetReferenceStatement: { ARN: '@ipset', Addresses: [...] } } 로 적어 두고 적용할 때 만든다.
//   · SearchString   글자 그대로 적는다(AWS SDK는 바이트를 받는다).

export const IPSET_AUTO = '@ipset'

// 종류 — 화면의 패싯과 구분줄에 쓴다. 규칙 JSON에서 뽑아낸다(ruleKind).
export const BASELINE_KINDS = {
  managed: { label: 'AWS 관리형 묶음' },
  ip:      { label: 'IP 대역' },
  geo:     { label: '국가' },
  text:    { label: '문자열 · 정규식' },
  inject:  { label: 'SQL 인젝션 · XSS' },
  size:    { label: '크기 제한' },
  rate:    { label: '속도 제한' },
  combo:   { label: '여러 조건' },
  other:   { label: '기타 (JSON)' },
}

export const BASELINE_SCOPES = {
  ALL:        { label: '모든 Web ACL', short: '전체' },
  REGIONAL:   { label: '리전 Web ACL 전부', short: '리전' },
  CLOUDFRONT: { label: '글로벌(CloudFront) Web ACL 전부', short: '글로벌' },
  SELECTED:   { label: '선택한 Web ACL만', short: '선택' },
}

export const BASELINE_ACTIONS = {
  block:   { label: '차단', json: { Block: {} } },
  count:   { label: '집계만', json: { Count: {} } },
  allow:   { label: '허용', json: { Allow: {} } },
  captcha: { label: 'CAPTCHA', json: { Captcha: {} } },
}

// 점검 결과에 올리는 체크 ID. Prowler 체크와 같은 표에 섞이므로 앞머리로 구분한다.
export const BASELINE_CHECK = {
  missing: 'waf_baseline_rule_missing',
  changed: 'waf_baseline_rule_changed',
}

// ── Web ACL ──

// 수집 결과(aws_resource_snapshots)의 region 칸에 스코프가 들어 있다 — CLOUDFRONT가 아니면 리전이다.
export const aclScope = (acl) => (acl?.region === 'CLOUDFRONT' ? 'CLOUDFRONT' : 'REGIONAL')

// 지금 실제로 있는 Web ACL만, 가장 최근 모습으로.
//
// 스냅샷은 덧붙이기만 하는 이력이라 한 Web ACL에 여러 행이 있고 지워진 것도 남아 있다.
// '이번 수집에서 보였는가'는 aws_resource_seen에만 있다 — 그 종류의 가장 최근 시각과 같은 것이 지금 있는 것이다.
export function liveWebAcls(snapshots, seen) {
  const mine = (seen || []).filter((s) => s.resource_type === 'waf_web_acl')
  const runAt = Math.max(0, ...mine.map((s) => Date.parse(s.last_seen_at)))
  const seenAt = new Map(mine.map((s) => [s.resource_id, Date.parse(s.last_seen_at)]))
  const latest = new Map()
  for (const s of snapshots || []) {
    if (s.resource_type !== 'waf_web_acl') continue
    const cur = latest.get(s.resource_id)
    if (!cur || Date.parse(s.collected_at) > Date.parse(cur.collected_at)) latest.set(s.resource_id, s)
  }
  return [...latest.values()]
    .filter((s) => !runAt || !seenAt.has(s.resource_id) || seenAt.get(s.resource_id) >= runAt)
    .sort((a, b) => String(a.resource_name).localeCompare(String(b.resource_name)))
}

// 이 기본 룰이 이 Web ACL에 해당하는지.
export function appliesTo(b, acl) {
  if (b.enabled === false) return false
  if (b.scope === 'SELECTED') return (b.acl_ids || []).includes(acl.resource_id)
  return !b.scope || b.scope === 'ALL' || b.scope === aclScope(acl)
}

// Web ACL 안에서 쓰는 규칙 이름.
export const wafRuleName = (b) => b?.rule?.Name || b?.name

// ── 규칙 읽기 ──

const stmtKey = (s) => Object.keys(s || {})[0]
const groupOf = (rule) => rule?.Statement?.ManagedRuleGroupStatement

// SearchString은 우리 쪽은 글자, AWS에서 읽어 온 쪽은 바이트(Uint8Array나 {"0":47,...})다.
function textOf(v) {
  if (v == null) return ''
  if (typeof v === 'string') return v
  const bytes = v instanceof Uint8Array ? v : Uint8Array.from(Object.keys(v).sort((a, b) => a - b).map((k) => v[k]))
  return new TextDecoder().decode(bytes)
}

// 동작 한 낱말. 관리형 묶음은 Action이 아니라 OverrideAction을 쓴다(None = 묶음 규칙대로).
export function actionKey(rule) {
  if (rule?.OverrideAction) return rule.OverrideAction.Count ? 'group_count' : 'group'
  const k = stmtKey(rule?.Action)
  return k ? k.toLowerCase() : 'none'
}
const ACTION_LABEL = {
  block: '차단', count: '집계만', allow: '허용', captcha: 'CAPTCHA', challenge: '챌린지',
  group: '묶음 규칙대로 차단', group_count: '집계만', none: '없음',
}
export const actionLabel = (rule) => ACTION_LABEL[actionKey(rule)] || actionKey(rule)

export function ruleKind(rule) {
  const s = rule?.Statement || {}
  const k = stmtKey(s)
  if (k === 'NotStatement') return ruleKind({ Statement: s.NotStatement.Statement })
  if (k === 'AndStatement' || k === 'OrStatement') return 'combo'
  return {
    ManagedRuleGroupStatement: 'managed', IPSetReferenceStatement: 'ip', GeoMatchStatement: 'geo',
    ByteMatchStatement: 'text', RegexMatchStatement: 'text', SqliMatchStatement: 'inject', XssMatchStatement: 'inject',
    SizeConstraintStatement: 'size', RateBasedStatement: 'rate',
  }[k] || 'other'
}

export const FIELDS = [
  { key: 'uri_path', label: 'URI 경로' },
  { key: 'query_string', label: '쿼리스트링' },
  { key: 'header', label: '헤더' },
  { key: 'body', label: '본문' },
  { key: 'method', label: '메서드' },
]
export const POSITIONS = [
  { key: 'CONTAINS', label: '포함' },
  { key: 'STARTS_WITH', label: '시작' },
  { key: 'ENDS_WITH', label: '끝' },
  { key: 'EXACTLY', label: '정확히 일치' },
]
export const SIZE_OPS = [
  { key: 'GT', label: '초과' }, { key: 'GE', label: '이상' }, { key: 'LT', label: '미만' },
  { key: 'LE', label: '이하' }, { key: 'EQ', label: '같음' }, { key: 'NE', label: '다름' },
]
export const MANAGED_GROUPS = [
  { name: 'AWSManagedRulesCommonRuleSet',          label: '공통 규칙 (Common)' },
  { name: 'AWSManagedRulesKnownBadInputsRuleSet',  label: '알려진 악성 입력' },
  { name: 'AWSManagedRulesSQLiRuleSet',            label: 'SQL 인젝션' },
  { name: 'AWSManagedRulesAmazonIpReputationList', label: 'IP 평판 목록' },
  { name: 'AWSManagedRulesAnonymousIpList',        label: '익명 IP (VPN · Tor)' },
  { name: 'AWSManagedRulesLinuxRuleSet',           label: 'Linux OS' },
  { name: 'AWSManagedRulesAdminProtectionRuleSet', label: '관리자 페이지 보호' },
]
export const groupLabel = (name) => MANAGED_GROUPS.find((g) => g.name === name)?.label || name

function fieldLabel(f) {
  if (!f) return '요청'
  if (f.UriPath) return 'URI 경로'
  if (f.QueryString) return '쿼리스트링'
  if (f.SingleHeader) return `헤더(${f.SingleHeader.Name})`
  if (f.Body) return '본문'
  if (f.Method) return '메서드'
  if (f.AllQueryArguments) return '쿼리 인자 전체'
  if (f.SingleQueryArgument) return `쿼리 인자(${f.SingleQueryArgument.Name})`
  if (f.Headers) return '헤더 전체'
  if (f.Cookies) return '쿠키'
  if (f.JsonBody) return 'JSON 본문'
  return stmtKey(f) || '요청'
}
const labelOf = (list, key) => list.find((x) => x.key === key)?.label || key

// 조건 하나를 우리말로. 모르는 조건은 이름을 그대로 보여 준다 — 틀리게 풀이하느니 그대로 두는 편이 낫다.
function describeStatement(s) {
  const k = stmtKey(s)
  const v = s?.[k] || {}
  switch (k) {
    case 'ManagedRuleGroupStatement':
      return `AWS 관리형 묶음 '${groupLabel(v.Name)}'에 걸림`
        + (v.ScopeDownStatement ? ` (대상: ${describeStatement(v.ScopeDownStatement)})` : '')
    case 'IPSetReferenceStatement':
      return v.ARN === IPSET_AUTO
        ? `보낸 IP가 ${(v.Addresses || []).join(', ')}`
        : `보낸 IP가 IP 세트 '${String(v.ARN).split('/').slice(-2, -1)[0] || v.ARN}'에 있음`
    case 'GeoMatchStatement': return `보낸 나라가 ${(v.CountryCodes || []).join(', ')}`
    case 'ByteMatchStatement': {
      const f = fieldLabel(v.FieldToMatch)
      const t = `"${textOf(v.SearchString)}"`
      return {
        STARTS_WITH: `${f}가 ${t}(으)로 시작`, ENDS_WITH: `${f}가 ${t}(으)로 끝남`, EXACTLY: `${f}가 ${t}와 같음`,
      }[v.PositionalConstraint] || `${f}에 ${t} 포함`
    }
    case 'RegexMatchStatement': return `${fieldLabel(v.FieldToMatch)}가 정규식 /${v.RegexString}/ 에 맞음`
    case 'SqliMatchStatement': return `${fieldLabel(v.FieldToMatch)}에서 SQL 인젝션 탐지`
    case 'XssMatchStatement': return `${fieldLabel(v.FieldToMatch)}에서 XSS 탐지`
    case 'SizeConstraintStatement': return `${fieldLabel(v.FieldToMatch)} 크기 ${v.Size}바이트 ${labelOf(SIZE_OPS, v.ComparisonOperator)}`
    case 'AndStatement': return (v.Statements || []).map(wrap).join(' 그리고 ')
    case 'OrStatement': return (v.Statements || []).map(wrap).join(' 또는 ')
    case 'NotStatement': return `[${describeStatement(v.Statement)}]이 아님`
    case 'RateBasedStatement':
      return `${v.ScopeDownStatement ? `${wrap(v.ScopeDownStatement)} 요청을 ` : ''}한 IP가 ${Math.round((v.EvaluationWindowSec || 300) / 60)}분에 ${v.Limit}건 넘게 보냄`
    default: return `기타 조건 (${k || '없음'})`
  }
}
function wrap(s) {
  return ['AndStatement', 'OrStatement'].includes(stmtKey(s)) ? `(${describeStatement(s)})` : describeStatement(s)
}

// 규칙 풀이: 조건 → 동작.
export const describeCondition = (rule) => describeStatement(rule?.Statement)
export const describeRule = (rule) => `${describeCondition(rule)} → ${actionLabel(rule)}`

// ── 판정 ──

// base의 모든 값이 actual에도 같은 값으로 있는가. actual에만 있는 값은 무시한다 —
// AWS는 우리가 안 적은 기본값(EvaluationWindowSec 등)을 채워서 돌려준다. 그걸 '달라짐'으로 보면 전부 걸린다.
function covers(base, actual, key) {
  if (key === 'SearchString') return textOf(base) === textOf(actual)
  if (Array.isArray(base)) {
    return Array.isArray(actual) && base.length === actual.length && base.every((b, i) => covers(b, actual[i]))
  }
  if (base && typeof base === 'object') {
    if (!actual || typeof actual !== 'object') return false
    // IP 세트는 Web ACL마다 따로 만들어져 ARN이 다르다. 세트 안의 주소까지는 수집하지 않으므로 '세트를 보고 있다'까지만 확인한다.
    if (base.ARN === IPSET_AUTO) return typeof actual.ARN === 'string'
    return Object.keys(base).every((k) => covers(base[k], actual[k], k))
  }
  // 헤더 이름은 AWS가 소문자로 돌려준다
  if (key === 'Name' && typeof base === 'string' && typeof actual === 'string') return base.toLowerCase() === actual.toLowerCase()
  return base === actual
}

function findInAcl(b, acl) {
  const rules = acl?.raw_data?.Rules || []
  const name = wafRuleName(b)
  const g = groupOf(b.rule)
  return rules.find((r) => r.Name === name)
    // 관리형 묶음은 다른 이름으로 달아 둔 경우가 있다 — 묶음 이름으로 한 번 더 찾는다
    || (g ? rules.find((r) => groupOf(r)?.Name === g.Name) : undefined)
}

// 기본 룰 하나가 Web ACL 하나에서 어떤 상태인지.
//   ok        있고 정한 대로다
//   missing   없다
//   changed   있지만 정한 것과 다르다 — 차단을 집계로 바꾼 것처럼, 지운 것과 같은데 목록에는 남아 있어 눈에 안 띈다
export function ruleState(b, acl) {
  const found = findInAcl(b, acl)
  if (!found) return { state: 'missing', why: '규칙이 없습니다' }
  if (actionKey(found) !== actionKey(b.rule)) {
    return { state: 'changed', why: `동작이 '${actionLabel(b.rule)}'에서 '${actionLabel(found)}'(으)로 바뀌어 있습니다` }
  }
  if (!covers(b.rule.Statement, found.Statement)) return { state: 'changed', why: '조건이 정해 둔 것과 다릅니다' }
  return { state: 'ok', why: '' }
}

// Web ACL 하나에 대해 해당하는 기본 룰 전부의 상태.
export function aclStatus(acl, rules) {
  return rules.filter((b) => appliesTo(b, acl)).map((b) => ({ rule: b, ...ruleState(b, acl) }))
}

// 일괄 적용 대상 — 어긋난 Web ACL과 거기 넣을(add)·되돌릴(fix) 규칙 이름.
export function driftTargets(acls, rules) {
  const out = []
  for (const acl of acls) {
    const st = aclStatus(acl, rules)
    const add = st.filter((s) => s.state === 'missing').map((s) => wafRuleName(s.rule))
    const fix = st.filter((s) => s.state === 'changed').map((s) => wafRuleName(s.rule))
    if (add.length || fix.length) {
      out.push({ web_acl_id: acl.resource_id, web_acl_name: acl.resource_name, scope: aclScope(acl), add, fix })
    }
  }
  return out
}

// 점검 결과 행. (체크, Web ACL) 하나당 한 행이라 걸린 규칙 이름은 detail에 모은다.
//
// 이탈 감지를 꺼 둔 기본 룰(detect = false)은 여기서 뺀다. 화면에는 여전히 '어긋남'으로 보이고 일괄 적용도 되지만
// 점검 결과와 알림에는 오르지 않는다 — 아직 시험 중인 규칙이 매일 위반으로 울리는 것을 막는다.
export function baselineFindings(acls, rules) {
  const rows = []
  let passed = 0
  const watched = rules.filter((b) => b.detect !== false)
  for (const acl of acls) {
    const st = aclStatus(acl, watched)
    if (st.length === 0) continue
    for (const [state, check] of [['missing', BASELINE_CHECK.missing], ['changed', BASELINE_CHECK.changed]]) {
      const hit = st.filter((s) => s.state === state)
      if (!hit.length) { passed++; continue }
      rows.push({
        check_id: check,
        resource_id: acl.resource_id,
        resource_arn: acl.raw_data?.ARN || null,
        region: acl.region,
        severity: 'high',
        title: state === 'missing' ? 'WAF 기본 룰이 빠져 있습니다' : 'WAF 기본 룰이 정해 둔 것과 다릅니다',
        detail: `Web ACL ${acl.resource_name}: ${hit.map((s) => `${wafRuleName(s.rule)}${state === 'changed' ? ` (${s.why})` : ''}`).join(', ')}`,
      })
    }
  }
  return { rows, passed }
}

// 판정에 필요한 것을 DB에서 읽는다 — 기본 룰과 지금 있는 Web ACL.
// 수집 함수와 점검 에이전트가 쓴다(둘 다 service_role 클라이언트를 넘긴다). 화면은 같은 표를 직접 읽는다.
export async function loadBaselineState(supabase) {
  const [r, s, n] = await Promise.all([
    supabase.from('waf_baseline_rules').select('*').order('created_at', { ascending: true }),
    supabase.from('aws_resource_snapshots').select('*').eq('resource_type', 'waf_web_acl')
      .order('collected_at', { ascending: false }).limit(500),
    supabase.from('aws_resource_seen').select('*').eq('resource_type', 'waf_web_acl'),
  ])
  for (const x of [r, s, n]) if (x.error) throw new Error(x.error.message)
  return { rules: r.data || [], acls: liveWebAcls(s.data, n.data) }
}

// ── 양식 ⇄ 규칙 JSON ──

export const emptyCondition = () => ({
  kind: 'string', not: false, field: 'uri_path', header_name: '', position: 'CONTAINS', pattern: '',
  cidrs: '', countries: '', op: 'GT', size: '8192',
})
export const emptyForm = () => ({
  name: '', managed: false, group: MANAGED_GROUPS[0].name, action: 'block',
  conditions: [emptyCondition()], match: 'all', rate: false, limit: '2000',
})

const metricName = (s) => String(s || '').replace(/[^A-Za-z0-9_-]/g, '') || 'rule'
const vis = (name) => ({ SampledRequestsEnabled: true, CloudWatchMetricsEnabled: true, MetricName: metricName(name) })
const cidrOf = (s) => (s.includes('/') ? s : `${s}/32`)
const splitList = (s) => String(s || '').split(/[\s,]+/).map((x) => x.trim()).filter(Boolean)
const usesField = (kind) => ['string', 'regex', 'sqli', 'xss', 'size'].includes(kind)

function fieldJson(c) {
  switch (c.field) {
    case 'query_string': return { QueryString: {} }
    case 'header': return { SingleHeader: { Name: String(c.header_name || '').trim().toLowerCase() } }
    case 'body': return { Body: { OversizeHandling: 'CONTINUE' } }
    case 'method': return { Method: {} }
    default: return { UriPath: {} }
  }
}
// 탐지 조건은 주소에 %27처럼 숨겨 보낸 것을 풀어서 본다. 문자열·정규식은 적은 그대로 본다.
const TEXT_NONE = [{ Priority: 0, Type: 'NONE' }]
const TEXT_DECODE = [{ Priority: 0, Type: 'URL_DECODE' }]

function conditionJson(c) {
  let s
  if (c.kind === 'ip') s = { IPSetReferenceStatement: { ARN: IPSET_AUTO, Addresses: splitList(c.cidrs).map(cidrOf) } }
  else if (c.kind === 'geo') s = { GeoMatchStatement: { CountryCodes: splitList(c.countries).map((x) => x.toUpperCase()) } }
  else if (c.kind === 'regex') s = { RegexMatchStatement: { RegexString: String(c.pattern), FieldToMatch: fieldJson(c), TextTransformations: TEXT_NONE } }
  else if (c.kind === 'sqli') s = { SqliMatchStatement: { FieldToMatch: fieldJson(c), TextTransformations: TEXT_DECODE } }
  else if (c.kind === 'xss') s = { XssMatchStatement: { FieldToMatch: fieldJson(c), TextTransformations: TEXT_DECODE } }
  else if (c.kind === 'size') s = { SizeConstraintStatement: { FieldToMatch: fieldJson(c), ComparisonOperator: c.op, Size: Number(c.size), TextTransformations: TEXT_NONE } }
  else s = { ByteMatchStatement: { SearchString: String(c.pattern), FieldToMatch: fieldJson(c), TextTransformations: TEXT_NONE, PositionalConstraint: c.position } }
  return c.not ? { NotStatement: { Statement: s } } : s
}

// 양식에서 빠진 것을 찾는다. 없으면 null.
export function formError(f) {
  if (f.managed) return null
  if (!/^[A-Za-z0-9_-]{1,128}$/.test(String(f.name).trim())) return '이름은 영문·숫자·-·_ 만 쓸 수 있습니다 (Web ACL 안의 규칙 이름이 됩니다)'
  if (!f.rate && f.conditions.length === 0) return '조건을 하나 이상 넣어 주세요'
  for (const [i, c] of f.conditions.entries()) {
    const n = f.conditions.length > 1 ? `조건 ${i + 1}: ` : ''
    if (c.kind === 'ip' && splitList(c.cidrs).length === 0) return `${n}IP 대역을 입력해 주세요`
    if (c.kind === 'ip' && splitList(c.cidrs).some((x) => !/^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$/.test(x))) return `${n}IP 대역 형식이 맞지 않습니다 (예: 198.51.100.0/24)`
    if (c.kind === 'geo' && splitList(c.countries).length === 0) return `${n}나라 코드를 입력해 주세요 (예: KR, US)`
    if (c.kind === 'geo' && splitList(c.countries).some((x) => !/^[A-Za-z]{2}$/.test(x))) return `${n}나라 코드는 두 글자입니다 (예: KR, US)`
    if ((c.kind === 'string' || c.kind === 'regex') && !String(c.pattern).trim()) return `${n}찾을 내용을 입력해 주세요`
    if (c.kind === 'size' && !(String(c.size).trim() !== '' && Number(c.size) >= 0)) return `${n}크기를 숫자로 입력해 주세요`
    if (usesField(c.kind) && c.field === 'header' && !String(c.header_name).trim()) return `${n}헤더 이름을 입력해 주세요`
  }
  if (f.rate && !(Number(f.limit) >= 10)) return '속도 제한 한도는 10 이상이어야 합니다'
  return null
}

export function formToRule(f) {
  if (f.managed) {
    return {
      Name: f.group, Statement: { ManagedRuleGroupStatement: { VendorName: 'AWS', Name: f.group } },
      OverrideAction: f.action === 'count' ? { Count: {} } : { None: {} }, VisibilityConfig: vis(f.group),
    }
  }
  const parts = f.conditions.map(conditionJson)
  let cond = parts.length === 0 ? null
    : parts.length === 1 ? parts[0]
      : f.match === 'any' ? { OrStatement: { Statements: parts } } : { AndStatement: { Statements: parts } }
  if (f.rate) {
    cond = { RateBasedStatement: { Limit: Number(f.limit), AggregateKeyType: 'IP', ...(cond ? { ScopeDownStatement: cond } : {}) } }
  }
  const name = String(f.name).trim()
  return { Name: name, Statement: cond, Action: BASELINE_ACTIONS[f.action].json, VisibilityConfig: vis(name) }
}

// 키 순서와 상관없이 같은 값인지 — 붙여 넣은 JSON은 키 순서가 제각각이다.
const stable = (v) => JSON.stringify(v, (_k, x) => (x && typeof x === 'object' && !Array.isArray(x)
  ? Object.fromEntries(Object.keys(x).sort().map((k) => [k, x[k]])) : x))

function fieldForm(f) {
  if (f?.UriPath) return { field: 'uri_path' }
  if (f?.QueryString) return { field: 'query_string' }
  if (f?.SingleHeader) return { field: 'header', header_name: f.SingleHeader.Name }
  if (f?.Body) return { field: 'body' }
  if (f?.Method) return { field: 'method' }
  return null
}
function conditionForm(s) {
  const base = emptyCondition()
  let k = stmtKey(s)
  let v = s[k]
  if (k === 'NotStatement') { base.not = true; k = stmtKey(v.Statement); v = v.Statement[k] }
  if (k === 'IPSetReferenceStatement') return v.ARN === IPSET_AUTO ? { ...base, kind: 'ip', cidrs: (v.Addresses || []).join(', ') } : null
  if (k === 'GeoMatchStatement') return { ...base, kind: 'geo', countries: (v.CountryCodes || []).join(', ') }
  const f = fieldForm(v?.FieldToMatch)
  if (!f) return null
  if (k === 'ByteMatchStatement') return { ...base, ...f, kind: 'string', position: v.PositionalConstraint, pattern: textOf(v.SearchString) }
  if (k === 'RegexMatchStatement') return { ...base, ...f, kind: 'regex', pattern: v.RegexString }
  if (k === 'SqliMatchStatement') return { ...base, ...f, kind: 'sqli' }
  if (k === 'XssMatchStatement') return { ...base, ...f, kind: 'xss' }
  if (k === 'SizeConstraintStatement') return { ...base, ...f, kind: 'size', op: v.ComparisonOperator, size: String(v.Size) }
  return null
}

// 규칙 JSON을 양식으로. 양식이 담지 못하는 규칙이면 null — 그때는 JSON으로만 고친다.
// 되돌렸을 때(formToRule) 원래와 같아지는지까지 확인한다. 양식이 모르는 값을 조용히 버리면 안 된다.
export function ruleToForm(rule) {
  try {
    const f = emptyForm()
    f.name = rule.Name || ''
    const g = groupOf(rule)
    if (g) {
      Object.assign(f, { managed: true, group: g.Name, action: rule.OverrideAction?.Count ? 'count' : 'block' })
    } else {
      f.action = Object.keys(BASELINE_ACTIONS).find((a) => stable(BASELINE_ACTIONS[a].json) === stable(rule.Action))
      if (!f.action) return null
      let s = rule.Statement
      if (stmtKey(s) === 'RateBasedStatement') {
        f.rate = true
        f.limit = String(s.RateBasedStatement.Limit)
        s = s.RateBasedStatement.ScopeDownStatement || null
      }
      const k = stmtKey(s)
      const list = !s ? [] : k === 'AndStatement' || k === 'OrStatement' ? s[k].Statements : [s]
      if (k === 'OrStatement') f.match = 'any'
      f.conditions = list.map(conditionForm)
      if (f.conditions.some((c) => !c)) return null
    }
    const back = formToRule(f)
    const { Priority: _p, ...rest } = rule
    return stable(back) === stable({ ...rest, VisibilityConfig: rest.VisibilityConfig || back.VisibilityConfig }) ? f : null
  } catch {
    return null
  }
}

// JSON으로 직접 넣은 규칙을 확인하고 다듬는다. 형식만 본다 — 조건이 AWS에서 실제로 받아들여지는지는 적용할 때 AWS가 판단한다.
export function parseRuleJson(text) {
  let rule
  try { rule = JSON.parse(text) } catch (e) { return { error: `JSON 형식이 맞지 않습니다: ${e.message}` } }
  if (!rule || typeof rule !== 'object' || Array.isArray(rule)) return { error: '규칙 하나를 { } 로 적어 주세요' }
  if (!/^[A-Za-z0-9_-]{1,128}$/.test(rule.Name || '')) return { error: 'Name이 없거나 쓸 수 없는 글자가 있습니다 (영문·숫자·-·_)' }
  if (!rule.Statement || typeof rule.Statement !== 'object' || Object.keys(rule.Statement).length !== 1) return { error: 'Statement에 조건이 하나 있어야 합니다' }
  const grouped = !!(rule.Statement.ManagedRuleGroupStatement || rule.Statement.RuleGroupReferenceStatement)
  if (grouped && !rule.OverrideAction) return { error: '규칙 묶음에는 Action이 아니라 OverrideAction을 씁니다 (예: { "None": {} })' }
  if (!grouped && (!rule.Action || Object.keys(rule.Action).length !== 1)) return { error: 'Action이 하나 있어야 합니다 (예: { "Block": {} })' }
  if (!grouped && rule.OverrideAction) return { error: 'OverrideAction은 규칙 묶음에만 씁니다' }
  // 순서는 적용할 때 매긴다. 측정 이름이 없으면 규칙 이름으로 채운다.
  const { Priority: _p, ...rest } = rule
  return { rule: { ...rest, VisibilityConfig: rest.VisibilityConfig || vis(rule.Name) } }
}

// ── 적용 ── (적용 함수와 체험 사이트가 같이 쓴다)

// 기본 룰의 JSON을 AWS가 받는 모양으로 바꾼다.
//   makeIpSet(addresses, ruleName)  IP 세트를 만들고 ARN을 돌려준다(체험 사이트는 가짜 ARN)
//   bytes                           SearchString을 바이트로(SDK용). 체험 사이트는 글자 그대로 둔다
export async function materialize(rule, { makeIpSet, bytes = false } = {}) {
  const walk = async (node) => {
    if (Array.isArray(node)) return Promise.all(node.map(walk))
    if (!node || typeof node !== 'object') return node
    if (node.ARN === IPSET_AUTO) return { ARN: await makeIpSet(node.Addresses || [], rule.Name) }
    const out = {}
    for (const [k, v] of Object.entries(node)) {
      out[k] = k === 'SearchString' && bytes && typeof v === 'string' ? new TextEncoder().encode(v) : await walk(v)
    }
    return out
  }
  return { ...(await walk(rule)), Priority: 0 }
}

// 기존 규칙에 기본 룰을 합친다.
//   · 새로 만든 것(built)은 같은 이름의 기존 규칙을 대신한다 — 달라진 것을 되돌리는 경우
//   · 기본 룰은 맨 앞에(order 순서대로), 나머지는 원래 순서 그대로 뒤에 둔다
//   · 순서 번호는 0부터 다시 매긴다. WAF는 같은 번호가 둘이면 받지 않는다.
export function mergeBaseline(existing, built, order = []) {
  const fresh = new Map(built.map((r) => [r.Name, r]))
  // 같은 관리형 묶음을 다른 이름으로 달아 둔 것도 걷어 낸다 — 한 Web ACL에 같은 묶음을 두 번 넣으면 AWS가 받지 않는다
  const groups = new Set(built.map((r) => groupOf(r)?.Name).filter(Boolean))
  const kept = [...(existing || [])].sort((a, b) => (a.Priority ?? 0) - (b.Priority ?? 0))
    .filter((r) => !fresh.has(r.Name) && !groups.has(groupOf(r)?.Name))
  const rank = (r) => { const i = order.indexOf(r.Name); return i === -1 ? Infinity : i }
  const front = [...built, ...kept.filter((r) => rank(r) !== Infinity)].sort((a, b) => rank(a) - rank(b))
  const rest = kept.filter((r) => rank(r) === Infinity)
  return [...front, ...rest].map((r, i) => ({ ...r, Priority: i }))
}
