// 방화벽 기본 룰 — 보안 그룹과 네트워크 ACL이 지켜야 하는 기준.
//
// WAF 기본 룰(wafBaseline.js)과 같은 틀이다: 관리자가 기준을 정해 두면 화면·점검·적용 함수가
// 이 파일의 같은 판정을 쓴다. 그래서 아무것도 import하지 않는다(React도 Deno도 Node도 읽는다).
//
// WAF와 다른 점은 기준의 방향이다.
//   보안 그룹     '있으면 안 되는 규칙'을 정한다(금지). 예: 인터넷 전체에서 22번으로 들어오는 허용.
//                 어긋나면 그 허용 규칙을 걷어 낸다.
//   네트워크 ACL  '꼭 막혀 있어야 하는 것'을 정한다(필수). 예: 3389번은 어디서 와도 거부.
//                 어긋나면 거부 규칙을 넣는다.
//
// 기본 룰 하나 = { name, target, spec, scope, resource_ids, except_ids, detect, enabled, note }
//   보안 그룹 spec   { direction, protocol, ports, source: 'any' | 'outside', cidrs: [] }
//                    source 'any'     인터넷 전체(0.0.0.0/0, ::/0)에 연 것만 잡는다
//                    source 'outside' cidrs(허용 대역) 밖에 연 것을 전부 잡는다
//   NACL spec        { direction, protocol, ports, cidr }  — 이 트래픽은 거부되어야 한다

export const FW_TARGETS = {
  security_group: { label: '보안 그룹', kind: '금지', unit: '보안 그룹' },
  network_acl:    { label: '네트워크 ACL', kind: '필수', unit: 'NACL' },
}

export const FW_SCOPES = {
  ALL:      { label: '전부 (예외 빼고)', short: '전체' },
  SELECTED: { label: '선택한 것만', short: '선택' },
}

export const FW_DIRECTIONS = { ingress: '인바운드', egress: '아웃바운드' }
export const FW_PROTOCOLS = { tcp: 'TCP', udp: 'UDP', all: '모든 프로토콜' }

// 점검 결과에 올리는 체크 ID
export const FW_CHECK = {
  security_group: 'fw_baseline_sg_forbidden',
  network_acl: 'fw_baseline_nacl_missing',
}

// ── 주소·포트 ──

function ip4(s) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/.exec(String(s || '').trim())
  if (!m) return null
  const p = m.slice(1, 5).map(Number)
  const bits = m[5] === undefined ? 32 : Number(m[5])
  if (p.some((x) => x > 255) || bits > 32) return null
  const n = p[0] * 16777216 + p[1] * 65536 + p[2] * 256 + p[3]
  const size = 2 ** (32 - bits)
  return { base: Math.floor(n / size) * size, size }
}
export const isCidr = (s) => !!ip4(s)
// inner 대역이 outer 대역 안에 다 들어가는가
export function cidrInside(inner, outer) {
  const a = ip4(inner), b = ip4(outer)
  return !!a && !!b && a.base >= b.base && a.base + a.size <= b.base + b.size
}
const cidrOverlap = (x, y) => cidrInside(x, y) || cidrInside(y, x)

// '22, 3389, 8000-8100' → [[22,22],[3389,3389],[8000,8100]]. 비우면 모든 포트([]).
export function parsePorts(text) {
  const out = []
  for (const part of String(text || '').split(',').map((s) => s.trim()).filter(Boolean)) {
    const m = /^(\d{1,5})(?:\s*-\s*(\d{1,5}))?$/.exec(part)
    if (!m) return null
    const a = Number(m[1]), z = m[2] === undefined ? a : Number(m[2])
    if (a > 65535 || z > 65535 || a > z) return null
    out.push([a, z])
  }
  return out
}
const portText = (a, z) => (a === z ? String(a) : `${a}-${z}`)
export const splitList = (text) => String(text || '').split(',').map((s) => s.trim()).filter(Boolean)

// ── 리소스 ──

// 지금 실제로 있는 보안 그룹·NACL만, 가장 최근 모습으로 (스냅샷은 덧붙이기만 하는 이력이다).
export function liveResources(snapshots, seen) {
  const out = []
  for (const type of Object.keys(FW_TARGETS)) {
    const mine = (seen || []).filter((s) => s.resource_type === type)
    const runAt = Math.max(0, ...mine.map((s) => Date.parse(s.last_seen_at)))
    const seenAt = new Map(mine.map((s) => [s.resource_id, Date.parse(s.last_seen_at)]))
    const latest = new Map()
    for (const s of snapshots || []) {
      if (s.resource_type !== type) continue
      const cur = latest.get(s.resource_id)
      if (!cur || Date.parse(s.collected_at) > Date.parse(cur.collected_at)) latest.set(s.resource_id, s)
    }
    out.push(...[...latest.values()]
      .filter((s) => !runAt || !seenAt.has(s.resource_id) || seenAt.get(s.resource_id) >= runAt)
      .sort((a, b) => String(a.resource_name).localeCompare(String(b.resource_name))))
  }
  return out
}

// 화면에 보이는 이름. 이름이 같은 것(default)이 여럿이라 ID 끝을 붙인다.
export const resLabel = (r) => `${r.resource_name || r.resource_id} (${String(r.resource_id).slice(-6)})`

export function appliesTo(b, res) {
  if (b.enabled === false || b.target !== res.resource_type) return false
  if (b.scope === 'SELECTED') return (b.resource_ids || []).includes(res.resource_id)
  return !(b.except_ids || []).includes(res.resource_id)
}

// ── 읽기 ──

export function describeFw(b) {
  const s = b.spec || {}
  const dir = FW_DIRECTIONS[s.direction] || '인바운드'
  const ports = splitList(s.ports).join(', ')
  const what = `${FW_PROTOCOLS[s.protocol] || 'TCP'}${s.protocol === 'all' ? '' : ports ? ` ${ports}번` : ' 모든 포트'}`
  if (b.target === 'network_acl') {
    const from = s.cidr === '0.0.0.0/0' ? '어디서 오든' : `${s.cidr}에서 오는 것은`
    return `${dir} ${what} — ${from} 거부되어야 함`
  }
  const side = s.direction === 'egress' ? '나가는' : '들어오는'
  const who = s.source === 'outside'
    ? `${(s.cidrs || []).join(', ')} 밖${s.direction === 'egress' ? '으로' : '에서'}`
    : `인터넷 전체(0.0.0.0/0)${s.direction === 'egress' ? '로' : '에서'}`
  return `${who} ${what}${s.protocol === 'all' ? '로' : '으로'} ${side} 허용 금지`
}

// ── 판정 ──

// 보안 그룹: 금지에 걸리는 허용 규칙을 대역 단위로 뽑는다(걷어 낼 때도 그 대역만 걷는다).
function sgHits(b, sg) {
  const s = b.spec || {}
  const want = parsePorts(s.ports) || []
  const perms = (s.direction === 'egress' ? sg.raw_data?.IpPermissionsEgress : sg.raw_data?.IpPermissions) || []
  const bad4 = (c) => (s.source === 'outside' ? !(s.cidrs || []).some((a) => cidrInside(c, a)) : c === '0.0.0.0/0')
  const bad6 = (c) => (s.source === 'outside' ? true : c === '::/0')
  const hits = []
  for (const p of perms) {
    const every = p.IpProtocol === '-1'
    if (!every && s.protocol !== 'all' && p.IpProtocol !== s.protocol) continue
    if (!every && s.protocol !== 'all' && want.length && !want.some(([a, z]) => p.FromPort <= z && p.ToPort >= a)) continue
    const item = (cidr, v6) => {
      const proto = every ? '모든 트래픽' : `${String(p.IpProtocol).toUpperCase()} ${p.FromPort === undefined ? '' : portText(p.FromPort, p.ToPort)}`.trim()
      return {
        rule: b.name, direction: s.direction === 'egress' ? 'egress' : 'ingress',
        protocol: p.IpProtocol, from: p.FromPort ?? null, to: p.ToPort ?? null, cidr, v6,
        label: `${FW_DIRECTIONS[s.direction] || '인바운드'} ${proto} ${s.direction === 'egress' ? '→' : '←'} ${cidr}`,
      }
    }
    for (const r of p.IpRanges || []) if (bad4(r.CidrIp)) hits.push(item(r.CidrIp, false))
    for (const r of p.Ipv6Ranges || []) if (bad6(r.CidrIpv6)) hits.push(item(r.CidrIpv6, true))
  }
  return hits
}

const PROTO_NO = { tcp: '6', udp: '17', all: '-1' }

// NACL: 거부되어야 하는 트래픽 가운데 지금 허용되고 있는 것.
// NACL은 번호가 낮은 규칙부터 본다 — 덮는 거부 규칙이 있어도 그보다 앞에 겹치는 허용이 있으면 열려 있는 것이다.
// 맨 끝의 기본 거부(32767)도 거부 규칙으로 친다: 앞에서 연 적이 없으면 이미 막혀 있다.
function naclNeeds(b, acl) {
  const s = b.spec || {}
  const egress = s.direction === 'egress'
  const proto = PROTO_NO[s.protocol] || '6'
  const ranges = proto === '-1' ? [null] : ((parsePorts(s.ports) || []).length ? parsePorts(s.ports) : [null])
  const entries = (acl.raw_data?.Entries || []).filter((e) => !!e.Egress === egress && e.CidrBlock)
  const needs = []
  for (const range of ranges) {
    const protoHit = (e) => e.Protocol === '-1' || proto === '-1' || e.Protocol === proto
    const portCover = (e) => e.Protocol === '-1' || !range || (e.PortRange && e.PortRange.From <= range[0] && e.PortRange.To >= range[1])
    const portHit = (e) => e.Protocol === '-1' || !range || !e.PortRange || (e.PortRange.From <= range[1] && e.PortRange.To >= range[0])
    const allows = entries.filter((e) => e.RuleAction === 'allow' && protoHit(e) && portHit(e) && cidrOverlap(e.CidrBlock, s.cidr))
    const firstAllow = Math.min(Infinity, ...allows.map((e) => e.RuleNumber))
    const denied = entries.some((e) => e.RuleAction === 'deny' && (e.Protocol === '-1' || e.Protocol === proto)
      && portCover(e) && cidrInside(s.cidr, e.CidrBlock) && e.RuleNumber < firstAllow)
    if (denied) continue
    const what = `${FW_PROTOCOLS[s.protocol] || 'TCP'}${range ? ` ${portText(range[0], range[1])}` : ''}`
    needs.push({
      rule: b.name, direction: egress ? 'egress' : 'ingress', protocol: proto,
      from: range ? range[0] : null, to: range ? range[1] : null, cidr: s.cidr, before: firstAllow,
      label: `${FW_DIRECTIONS[egress ? 'egress' : 'ingress']} ${what} 거부 ${egress ? '→' : '←'} ${s.cidr}`,
    })
  }
  return needs
}

// 한 리소스에서 이 기본 룰이 지켜지는가. items = 어긋난 낱낱(보안 그룹: 걷어 낼 허용 / NACL: 넣을 거부)
export function fwState(b, res) {
  const items = b.target === 'network_acl' ? naclNeeds(b, res) : sgHits(b, res)
  return { state: items.length ? 'bad' : 'ok', items }
}

const itemKey = (i) => [i.direction, i.protocol, i.from, i.to, i.cidr].join('|')

// 일괄 조치 대상 — 리소스마다 걷어 낼 것(revoke)과 넣을 것(add).
// 기본 룰 여러 개가 같은 허용을 가리킬 수 있어 한 번만 담고, 어느 룰 때문인지는 이름을 모아 둔다.
export function fwTargets(resources, rules) {
  const out = []
  for (const res of resources) {
    const merged = new Map()
    for (const b of rules) {
      if (!appliesTo(b, res)) continue
      for (const it of fwState(b, res).items) {
        const k = itemKey(it)
        if (merged.has(k)) merged.get(k).rules.push(b.name)
        else merged.set(k, { ...it, rules: [b.name] })
      }
    }
    if (!merged.size) continue
    const items = [...merged.values()].map(({ rule: _rule, ...rest }) => rest)
    const t = { resource_type: res.resource_type, resource_id: res.resource_id, resource_name: res.resource_name, revoke: [], add: [] }
    if (res.resource_type === 'network_acl') {
      // 거부 규칙은 겹치는 허용보다 앞 번호여야 한다 — 그 앞의 빈 번호를 큰 쪽부터 쓴다
      const used = new Set((res.raw_data?.Entries || []).map((e) => `${!!e.Egress}:${e.RuleNumber}`))
      for (const it of items) {
        let no = Math.min(it.before, 32767) - 1
        while (no >= 1 && used.has(`${it.direction === 'egress'}:${no}`)) no--
        const { before: _before, ...rest } = it
        if (no >= 1) used.add(`${it.direction === 'egress'}:${no}`)
        t.add.push({ ...rest, rule_no: no >= 1 ? no : null, label: no >= 1 ? `${it.label} (규칙 번호 ${no})` : `${it.label} (넣을 빈 번호 없음)` })
      }
    } else {
      t.revoke = items
    }
    out.push(t)
  }
  return out
}

// 점검 결과 — 리소스 하나에 체크 하나. 이탈 감지를 끈 룰은 올리지 않는다.
export function fwFindings(resources, rules) {
  const rows = []
  let passed = 0
  const watched = rules.filter((b) => b.detect !== false)
  for (const res of resources) {
    const mine = watched.filter((b) => appliesTo(b, res))
    if (!mine.length) continue
    const bad = mine.map((b) => ({ b, items: fwState(b, res).items })).filter((x) => x.items.length)
    if (!bad.length) { passed++; continue }
    const sg = res.resource_type === 'security_group'
    rows.push({
      check_id: FW_CHECK[res.resource_type],
      resource_id: res.resource_id,
      resource_arn: res.raw_data?.SecurityGroupArn || null,
      region: res.region,
      severity: 'high',
      title: sg ? '보안 그룹에 금지된 허용 규칙이 있습니다' : '네트워크 ACL에 필수 거부 규칙이 없습니다',
      detail: `${sg ? '보안 그룹' : 'NACL'} ${res.resource_name}: ${bad.map((x) => `${x.b.name} (${x.items.map((i) => i.label).join('; ')})`).join(', ')}`,
    })
  }
  return { rows, passed }
}

export async function loadFwState(supabase) {
  const types = Object.keys(FW_TARGETS)
  const [r, s, n] = await Promise.all([
    supabase.from('fw_baseline_rules').select('*').order('created_at', { ascending: true }),
    supabase.from('aws_resource_snapshots').select('*').in('resource_type', types)
      .order('collected_at', { ascending: false }).limit(2000),
    supabase.from('aws_resource_seen').select('*').in('resource_type', types),
  ])
  for (const x of [r, s, n]) if (x.error) throw new Error(x.error.message)
  return { rules: r.data || [], resources: liveResources(s.data, n.data) }
}

// ── 양식 ──

export const emptySpec = (target) => (target === 'network_acl'
  ? { direction: 'ingress', protocol: 'tcp', ports: '', cidr: '0.0.0.0/0' }
  : { direction: 'ingress', protocol: 'tcp', ports: '', source: 'any', cidrs: [] })

export function specError(name, target, spec) {
  if (!/^[A-Za-z0-9_-]{3,60}$/.test(name || '')) return '이름은 영문·숫자·-·_ 로 3~60자여야 합니다'
  const ports = parsePorts(spec.ports)
  if (!ports) return '포트는 22, 3389, 8000-8100 처럼 적어 주세요'
  if (target === 'network_acl') {
    if (spec.protocol !== 'all' && ports.length === 0) return '거부할 포트를 적어 주세요'
    if (!isCidr(spec.cidr)) return '출발지 대역을 10.0.0.0/8 처럼 적어 주세요'
    return null
  }
  if (spec.source === 'outside') {
    if (!(spec.cidrs || []).length) return '허용 대역을 하나 이상 적어 주세요'
    const bad = spec.cidrs.find((c) => !isCidr(c))
    if (bad) return `대역 형식이 아닙니다: ${bad}`
  }
  return null
}
