// 방화벽 관리 화면이 쓰는 데이터 정리.
//
// 수집해 둔 보안 그룹 · 네트워크 ACL(aws_resource_snapshots)을 화면이 그리기 쉬운 모양으로 바꾸고,
// 화면에서 고른 삭제 · 추가를 기존 신청 네 가지(add_rules, delete_sg_rules, add_nacl_rules, delete_nacl_rules)로 묶는다.
// 판정은 하지 않는다 — 위험한 규칙인지는 lib/rules.js(접수 전 점검)와 보안 점검이 본다.

export const FW_TYPES = ['security_group', 'network_acl']
export const KIND = { sg: '보안 그룹', nacl: '네트워크 ACL' }
export const DIR = { in: '인바운드', out: '아웃바운드' }
const DIRECTION = { in: 'ingress', out: 'egress' }

// 포트 옆에 붙이는 이름 — 숫자만으로는 무엇인지 떠올리기 어렵다
export const SVC = {
  22: 'SSH', 80: 'HTTP', 443: 'HTTPS', 1433: 'MSSQL', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL',
  6379: 'Redis', 8080: 'HTTP 보조', 8443: 'HTTPS 보조', 27017: 'MongoDB', '1024-65535': '응답용 임시 포트',
}

const PROTO = { '-1': '전체', 6: 'TCP', 17: 'UDP', 1: 'ICMP', tcp: 'TCP', udp: 'UDP', icmp: 'ICMP' }
// NACL은 프로토콜이 번호로 온다. 신청은 이름으로 보낸다(서버가 다시 번호로 바꾼다).
const PROTO_NAME = { 6: 'tcp', 17: 'udp', 1: 'icmp', '-1': '-1' }
const portText = (a, z) => (a === undefined || a === null || a === -1 ? '전체' : a === z ? String(a) : `${a}-${z}`)

export const peerKind = (p) => (p === '0.0.0.0/0' || p === '::/0' ? 'any'
  : p.startsWith('그룹 ') || p.startsWith('접두사 목록 ') ? 'group'
    : /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(p) ? 'private' : 'public')
const PEER = { any: '모든 주소', group: '다른 보안 그룹', private: '사설 대역', public: '공인 대역' }
export const peerHint = (p) => (p.startsWith('접두사 목록 ') ? 'AWS 서비스 대역' : PEER[peerKind(p)])

// 지금 실제로 있는 보안 그룹 · NACL만, 가장 최근 모습으로 (스냅샷은 덧붙이기만 하는 이력이다).
export function liveResources(snapshots, seen) {
  const out = []
  for (const type of FW_TYPES) {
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

// 보안 그룹 규칙. raw 는 삭제 신청에 그대로 실어 보내는 값이다.
// 서버의 삭제는 IPv4 대역 규칙만 다룬다 — 다른 그룹을 가리키는 규칙과 IPv6는 raw 없이 보여 주기만 한다.
function sgRules(perms, dir, nameOf) {
  return (perms || []).flatMap((p) => {
    const base = { proto: PROTO[p.IpProtocol] || String(p.IpProtocol), ports: p.IpProtocol === '-1' ? '전체' : portText(p.FromPort, p.ToPort) }
    const raw = (cidr) => ({ direction: DIRECTION[dir], protocol: p.IpProtocol, from_port: p.FromPort ?? null, to_port: p.ToPort ?? null, cidr })
    return [
      ...(p.IpRanges || []).map((x) => ({ ...base, peer: x.CidrIp, raw: raw(x.CidrIp) })),
      ...(p.Ipv6Ranges || []).map((x) => ({ ...base, peer: x.CidrIpv6, raw: null, locked: 'IPv6 규칙은 AWS 콘솔에서 지웁니다' })),
      ...(p.UserIdGroupPairs || []).map((x) => ({ ...base, peer: `그룹 ${nameOf(x.GroupId)}`, raw: null, locked: '그룹을 가리키는 규칙은 AWS 콘솔에서 지웁니다' })),
      ...(p.PrefixListIds || []).map((x) => ({ ...base, peer: `접두사 목록 ${x.PrefixListId}`, raw: null, locked: '접두사 목록 규칙은 AWS 콘솔에서 지웁니다' })),
    ]
  })
}

function naclRules(entries, dir) {
  return (entries || []).filter((e) => !!e.Egress === (dir === 'out')).sort((a, b) => a.RuleNumber - b.RuleNumber).map((e) => {
    const fixed = e.RuleNumber === 32767
    return {
      no: e.RuleNumber, act: e.RuleAction === 'allow' ? '허용' : '거부',
      proto: PROTO[e.Protocol] || String(e.Protocol),
      ports: e.PortRange ? portText(e.PortRange.From, e.PortRange.To) : '전체',
      peer: e.CidrBlock || e.Ipv6CidrBlock || '',
      // 32767번은 AWS가 관리하는 마지막 거부 규칙이라 지울 수 없다
      raw: fixed ? null : {
        rule_no: e.RuleNumber, direction: DIRECTION[dir], action: e.RuleAction === 'allow' ? 'allow' : 'deny',
        protocol: PROTO_NAME[e.Protocol] ?? String(e.Protocol),
        from_port: e.PortRange ? e.PortRange.From : null, to_port: e.PortRange ? e.PortRange.To : null,
        cidr: e.CidrBlock || e.Ipv6CidrBlock || '',
      },
      locked: fixed ? '기본 규칙 — 지울 수 없음' : null,
      fixed,
    }
  })
}

/**
 * 화면용 목록.
 * { t: 'sg' | 'nacl', id, name, vpc, vpcId, vpcCidr, desc, use, in: [], out: [], at }
 */
export function toGroups(snapshots, seen, vpcs) {
  const live = liveResources(snapshots, seen)
  const vpcOf = new Map((vpcs || []).map((v) => [v.resource_id, v]))
  const nameOf = (id) => live.find((r) => r.resource_id === id)?.resource_name || id
  return live.map((r) => {
    const d = r.raw_data || {}
    const v = vpcOf.get(d.VpcId)
    const common = {
      id: r.resource_id, name: r.resource_name || r.resource_id,
      vpc: v?.resource_name || d.VpcId || '–', vpcId: d.VpcId || '', vpcCidr: v?.cidr || null, at: r.collected_at,
    }
    return r.resource_type === 'security_group'
      ? { ...common, t: 'sg', desc: d.Description || '', use: r.resource_name === 'default' ? 'VPC 기본 그룹' : '',
        in: sgRules(d.IpPermissions, 'in', nameOf), out: sgRules(d.IpPermissionsEgress, 'out', nameOf) }
      : { ...common, t: 'nacl', desc: '', use: `서브넷 ${(d.Associations || []).length}개`,
        in: naclRules(d.Entries, 'in'), out: naclRules(d.Entries, 'out') }
  })
}

export const ruleText = (r) => [r.no, r.act, r.proto, r.ports, r.peer].filter((x) => x !== undefined && x !== '').join(' ')

// 같은 규칙인지 가리는 값. 승인 대기 중인 신청과 지금 규칙을 맞춰 볼 때 쓴다.
export const sigOf = (t, raw) => (t === 'nacl'
  ? `${raw.direction}|${Number(raw.rule_no)}`
  : `${raw.direction}|${raw.protocol}|${raw.from_port ?? ''}|${raw.to_port ?? ''}|${raw.cidr}`)

// ── 추가 양식 ──

function ip4Cidr(s) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(String(s || '').trim())
  return !!m && m.slice(1, 5).every((x) => Number(x) <= 255) && Number(m[5]) <= 32
}

/**
 * 추가 양식에 적은 값을 규칙으로. 틀렸으면 { error } 를 준다.
 * f = { proto: 'tcp' | 'udp' | '-1', port, peer, no, act: 'allow' | 'deny' }
 */
export function buildRule(g, dir, f) {
  const nacl = g.t === 'nacl'
  const all = f.proto === '-1'
  const no = Number(f.no)
  if (nacl && !(Number.isInteger(no) && no >= 1 && no <= 32766)) return { error: '번호는 1~32766 사이로 적어 주세요' }
  if (nacl && g[dir].some((r) => r.no === no)) return { error: `${no}번은 이미 쓰고 있습니다` }
  const m = /^(\d{1,5})(?:\s*-\s*(\d{1,5}))?$/.exec(String(f.port || '').trim())
  const from = m ? Number(m[1]) : null
  const to = m ? (m[2] === undefined ? from : Number(m[2])) : null
  if (!all && (!m || from > 65535 || to > 65535 || from > to)) return { error: '포트는 443 또는 8000-8100 처럼 적어 주세요' }
  const cidr = String(f.peer || '').trim()
  if (!ip4Cidr(cidr)) return { error: '대역은 10.45.0.0/16 처럼 적어 주세요' }

  const raw = {
    ...(nacl ? { rule_no: no, action: f.act === 'deny' ? 'deny' : 'allow' } : {}),
    direction: DIRECTION[dir], protocol: f.proto,
    from_port: all ? null : from, to_port: all ? null : to, cidr,
  }
  return {
    rule: {
      ...(nacl ? { no, act: f.act === 'deny' ? '거부' : '허용' } : {}),
      proto: PROTO[f.proto], ports: all ? '전체' : portText(from, to), peer: cidr, raw,
    },
  }
}

// ── 신청으로 묶기 ──

/**
 * 고른 변경을 신청 단위로 묶는다. 방화벽 하나에 추가 한 건, 삭제 한 건까지 나온다.
 * dels: [{ gid, dir, i }]   adds: [{ gid, dir, rule }]
 */
export function buildRequests(groups, dels, adds, reason) {
  const out = []
  for (const g of groups) {
    const add = adds.filter((a) => a.gid === g.id).map((a) => a.rule.raw)
    const del = dels.filter((d) => d.gid === g.id).map((d) => g[d.dir][d.i]?.raw).filter(Boolean)
    const sg = g.t === 'sg'
    // 제목은 승인 목록에 뜨는 이름이다. 'default'는 VPC마다 있어 어느 것인지 붙여 준다.
    const title = g.name === 'default' ? `default (${g.vpc})` : g.name
    const base = { resource_type: sg ? 'security_group' : 'network_acl', title, target_id: g.id, reason }
    if (add.length) {
      out.push({
        ...base, action: sg ? 'add_rules' : 'add_nacl_rules', group: g,
        payload: sg
          ? { sg_name: g.name, vpc_id: null, target_vpc_cidr: g.vpcCidr, description: null, rules: add, expires_at: null }
          : { nacl_id: g.id, nacl_name: g.name, target_vpc_cidr: g.vpcCidr, rules: add },
      })
    }
    if (del.length) {
      out.push({
        ...base, action: sg ? 'delete_sg_rules' : 'delete_nacl_rules', group: g,
        payload: sg ? { sg_id: g.id, sg_name: g.name, rules: del } : { nacl_id: g.id, nacl_name: g.name, rules: del },
      })
    }
  }
  return out
}

/**
 * 승인을 기다리는 신청에 걸려 있는 규칙.
 * → { del: Map(gid → Set(sig)), add: Map(gid → [화면용 규칙]) }
 */
export function pendingMarks(requests) {
  const del = new Map(), add = new Map()
  for (const r of requests || []) {
    const gid = r.target_id || r.payload?.sg_id || r.payload?.nacl_id
    if (!gid) continue
    const nacl = r.resource_type === 'network_acl'
    for (const raw of r.payload?.rules || []) {
      if (r.action === 'delete_sg_rules' || r.action === 'delete_nacl_rules') {
        if (!del.has(gid)) del.set(gid, new Set())
        del.get(gid).add(sigOf(nacl ? 'nacl' : 'sg', raw))
      } else {
        if (!add.has(gid)) add.set(gid, [])
        add.get(gid).push({
          dir: raw.direction === 'egress' ? 'out' : 'in',
          ...(nacl ? { no: Number(raw.rule_no), act: raw.action === 'deny' ? '거부' : '허용' } : {}),
          proto: PROTO[raw.protocol] || String(raw.protocol),
          ports: raw.protocol === '-1' || raw.from_port == null ? '전체' : portText(raw.from_port, raw.to_port ?? raw.from_port),
          peer: raw.cidr,
        })
      }
    }
  }
  return { del, add }
}
