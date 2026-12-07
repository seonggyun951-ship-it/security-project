import { useState, useMemo, useEffect } from 'react'
import { supabase } from '../../lib/supabase'
import { fetchRows } from '../../lib/db'
import { ruleKind, groupLabel } from '../../lib/wafBaseline'
import {
  WAF_MANAGED_RULE_GROUPS, WAF_FIELDS, WAF_POSITIONS, IAM_READONLY_POLICIES,
  emptyRule, parsePortRange, normalizeCidr, emptyWafRule,
} from '../../lib/aws'
import ResourcePicker from '../../components/ResourcePicker'
import { liveCheck, LiveCheck, myIp, SG_PRESETS, ruleLabel } from '../../lib/request'

// 판정 상수와 규칙은 여기 두지 않는다. 규칙 엔진(lib/rules.js)이 접수 직전에
// 검사하고 결과를 창으로 보여준다 — 폼이 같은 규칙을 한 벌 더 들고 있으면
// 한쪽만 고쳐져 안내 문구와 실제 판정이 갈라진다.
// (실제로 "특정 IP로 제한하세요"라는 문구가 이미 특정 IP로 제한한 신청에도 떴다)
// 입력 중인 줄을 규칙 엔진이 받는 형태로 바꾼다.
// CIDR이 빈 줄은 아직 적는 중이므로 넘긴다 — 적자마자 "CIDR이 없습니다"가
// 뜨면 방해만 된다. 접수 직전 검사는 그대로 남아 있어 빈 줄을 다시 거른다.
const toCleanRules = (rules) => rules
  .filter((r) => r.cidr.trim())
  .map((r) => ({
    direction: r.direction, protocol: r.protocol,
    ...parsePortRange(r.port), cidr: normalizeCidr(r.cidr),
  }))

const EXPIRY_OPTIONS = [
  { value: '', label: '만료 없음 (영구)' },
  { value: '1', label: '1일' },
  { value: '3', label: '3일' },
  { value: '7', label: '1주' },
  { value: '14', label: '2주' },
  { value: '30', label: '1개월' },
  { value: '90', label: '3개월' },
]

export function SgForm({ sgOptions, recentIds = [], vpcOptions = [], accountId = '', onSubmit, submitting }) {
  const [action, setAction] = useState('add_rules')
  const [form, setForm] = useState({ sg_id: '', sg_name: '', vpc_id: '', description: '', reason: '', expires_in_days: '' })
  const [rules, setRules] = useState([emptyRule()])
  const [ipBusy, setIpBusy] = useState(false)

  const updateRule = (i, patch) => setRules((prev) => prev.map((r, idx) => (idx === i ? { ...r, ...patch } : r)))
  const addRule = () => setRules((prev) => [...prev, emptyRule()])
  const removeRule = (i) => setRules((prev) => prev.filter((_, idx) => idx !== i))

  const fillMyIp = async (i) => {
    setIpBusy(true)
    const ip = await myIp()
    setIpBusy(false)
    if (!ip) return alert('내 IP를 알아내지 못했습니다. 직접 입력해주세요.')
    updateRule(i, { cidr: `${ip}/32` })
  }

  // 이 규칙이 붙을 SG가 있는 VPC의 대역. 새 SG면 고른 VPC, 기존 SG면 그 SG의 VPC.
  // 판정이 '같은 개인정보 VPC 안의 통신'과 '바깥에서 그 대역으로 들어오는 것'을 가르는 데 쓴다.
  // payload에도 남겨 승인 화면·설명이 같은 값으로 판정하게 한다.
  const targetVpcId = action === 'create_sg'
    ? form.vpc_id.trim()
    : (sgOptions.find((o) => o.resource_id === form.sg_id)?.vpc_id || '')
  const targetVpcCidr = vpcOptions.find((v) => v.resource_id === targetVpcId)?.cidr || null

  // 적는 동안 규칙 엔진을 부른다. 판정 기준은 lib/rules.js 한 곳 그대로다.
  const live = useMemo(
    () => liveCheck('add_rules', { rules: toCleanRules(rules), target_vpc_cidr: targetVpcCidr }),
    [rules, targetVpcCidr])
  const hardBlocked = live.some((f) => f.severity === 'high' || f.severity === 'critical')

  const summary = useMemo(() => {
    const clean = toCleanRules(rules)
    if (action === 'create_sg' && !form.sg_name.trim()) return '새 SG 이름을 적어주세요'
    if (action === 'add_rules' && !form.sg_id) return '대상 보안 그룹을 골라주세요'
    if (clean.length === 0) return '규칙을 한 줄 이상 적어주세요'
    const target = action === 'create_sg' ? form.sg_name.trim() : (sgOptions.find((o) => o.resource_id === form.sg_id)?.resource_name || form.sg_id)
    const exp = EXPIRY_OPTIONS.find((o) => o.value === form.expires_in_days)?.label || ''
    return `${target}에 규칙 ${clean.length}개 · ${clean.map(ruleLabel).join(', ')}${exp ? ` · ${exp}` : ''}`
  }, [action, form, rules, sgOptions])

  const reset = () => {
    setForm({ sg_id: '', sg_name: '', vpc_id: '', description: '', reason: '', expires_in_days: '' })
    setRules([emptyRule()])
  }

  const submit = async () => {
    if (action === 'add_rules' && !form.sg_id.trim()) return alert('SG ID는 필수입니다')
    if (action === 'create_sg' && (!form.sg_name.trim() || !form.vpc_id.trim())) return alert('SG 이름과 VPC ID는 필수입니다')
    const cleanRules = toCleanRules(rules)
    if (cleanRules.length === 0) return alert('규칙을 최소 1개 이상 입력해주세요 (CIDR 필수)')

    // 위험 판정은 여기서 하지 않는다. 접수 직전에 규칙 엔진이 검사하고
    // 그 결과를 창으로 보여준다 (AwsRequest.submitRequest).

    const expiresAt = form.expires_in_days
      ? new Date(Date.now() + Number(form.expires_in_days) * 86400000).toISOString()
      : null

    const ok = await onSubmit({
      resource_type: 'security_group',
      action,
      title: action === 'create_sg' ? form.sg_name.trim() : (form.sg_id.trim()),
      target_id: action === 'add_rules' ? form.sg_id.trim() : null,
      payload: {
        sg_name: form.sg_name.trim() || null,
        vpc_id: action === 'create_sg' ? form.vpc_id.trim() : null,
        target_vpc_cidr: targetVpcCidr,
        description: form.description.trim() || null,
        rules: cleanRules,
        expires_at: expiresAt,
      },
      reason: form.reason.trim() || null,
    })
    if (ok) reset()
  }

  return (
    <>
      <div className="ac-filter-row">
        <button className={`ac-filter-btn ${action === 'add_rules' ? 'active' : ''}`} onClick={() => setAction('add_rules')}>기존 SG에 규칙 추가</button>
        <button className={`ac-filter-btn ${action === 'create_sg' ? 'active' : ''}`} onClick={() => setAction('create_sg')}>신규 SG 생성</button>
      </div>

      {action === 'add_rules' ? (
        <div className="ac-field">
          <label className="ac-label">대상 Security Group</label>
          <ResourcePicker options={sgOptions} value={form.sg_id} recentIds={recentIds}
            vpcs={vpcOptions} accountId={accountId} label="보안 그룹"
            onChange={(id) => setForm({ ...form, sg_id: id })} />
        </div>
      ) : (
        <>
          <div className="ac-form-row">
            <div className="ac-field">
              <label className="ac-label">새 SG 이름</label>
              <input className="ac-input" value={form.sg_name} onChange={(e) => setForm({ ...form, sg_name: e.target.value })} />
            </div>
            <div className="ac-field">
              <label className="ac-label">VPC ID</label>
              <input className="ac-input" placeholder="예: vpc-0123abcd" value={form.vpc_id} onChange={(e) => setForm({ ...form, vpc_id: e.target.value })} />
            </div>
          </div>
          <div className="ac-form-row">
            <div className="ac-field">
              <label className="ac-label">설명 (선택)</label>
              <input className="ac-input" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />
            </div>
          </div>
        </>
      )}

      <div className="ac-card-title" style={{ fontSize: 13, marginTop: 16 }}>규칙</div>
      {/* 포트를 외우지 않아도 되게 한다. 22가 SSH인지 3389가 RDP인지는
          알아서 알아야 할 일이 아니다. */}
      <div className="rq-presets">
        {SG_PRESETS.map((p) => (
          <button key={p.label} type="button" className="rq-preset"
            onClick={() => setRules((prev) => [...prev, { ...emptyRule(), port: p.port }])}>
            {p.label}<span className="p">{p.port}</span>
          </button>
        ))}
        <button type="button" className="rq-preset" onClick={addRule}>직접 입력</button>
      </div>

      <div className="ac-rule-table">
        <div className="ac-rule-row ac-rule-head">
          <span>방향</span><span>프로토콜</span><span>포트</span><span>어디서</span><span></span>
        </div>
        {rules.map((r, i) => (
          <div key={i} className="ac-rule-row">
            <select className="ac-input" value={r.direction} onChange={(e) => updateRule(i, { direction: e.target.value })}>
              <option value="ingress">인바운드</option>
              <option value="egress">아웃바운드</option>
            </select>
            <select className="ac-input" value={r.protocol} onChange={(e) => updateRule(i, { protocol: e.target.value })}>
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
              <option value="icmp">ICMP</option>
              <option value="-1">전체</option>
            </select>
            <input className="ac-input" placeholder="22 또는 1000-2000" value={r.port} onChange={(e) => updateRule(i, { port: e.target.value })} />
            <input className="ac-input" placeholder="1.2.3.4/32" value={r.cidr} onChange={(e) => updateRule(i, { cidr: e.target.value })} />
            <span className="ac-rule-tail">
              {/* 가장 흔한 경우인데 지금은 내 IP를 알려고 다른 사이트를 열어야 한다 */}
              <button type="button" className="rq-myip" disabled={ipBusy}
                onClick={() => fillMyIp(i)}>{ipBusy ? '…' : '내 IP'}</button>
              {rules.length > 1 && (
                <button type="button" className="rq-del" onClick={() => removeRule(i)} aria-label="줄 삭제">×</button>
              )}
            </span>
          </div>
        ))}
      </div>
      <button className="ac-btn ac-btn-secondary" onClick={addRule} style={{ marginTop: 8 }}>+ 규칙 추가</button>

      {/* 적는 동안 점검한다. 판정은 lib/rules.js 한 곳 그대로이고 부르는 시점만 앞당겼다 —
          지금까지는 제출을 누른 뒤에야 창이 떠서, 막히면 되돌아가 고쳐야 했다. */}
      <LiveCheck findings={live} />

      <div className="ac-form-row">
        <div className="ac-field">
          <label className="ac-label">신청 사유</label>
          <input className="ac-input" value={form.reason} onChange={(e) => setForm({ ...form, reason: e.target.value })} />
        </div>
        <div className="ac-field">
          <label className="ac-label">만료 기간</label>
          <select className="ac-input" value={form.expires_in_days} onChange={(e) => setForm({ ...form, expires_in_days: e.target.value })}>
            {EXPIRY_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
          </select>
        </div>
      </div>
      {/* 무엇을 신청하는지 누르기 직전에 한 줄로 확인한다 */}
      <div className="rq-review">
        <div className="rq-sum">{summary}</div>
        <button className="ac-btn" onClick={submit} disabled={submitting || hardBlocked}>
          {submitting ? '신청 중…' : '신청하기'}
        </button>
      </div>
    </>
  )
}

// 새 Web ACL에 함께 들어가는 WAF 기본 룰. 신청자가 고르는 것이 아니라 관리자가 정해 둔 것이라
// 고르는 칸이 아니라 안내로 보여 준다 — 적용 함수(aws-request-apply)가 만들 때 넣는다.
function BaselineNote({ scope }) {
  const [rules, setRules] = useState([])
  useEffect(() => {
    fetchRows(supabase.from('waf_baseline_rules').select('name, rule, scope, enabled'), 'WAF 기본 룰')
      .then(({ rows }) => setRules(rows))
  }, [])
  const mine = rules.filter((b) => b.enabled !== false && (b.scope === 'ALL' || b.scope === scope))
  if (mine.length === 0) return null
  return (
    <p className="ac-sub" style={{ marginTop: 12, marginBottom: 0 }}>
      관리자가 정한 기본 룰 {mine.length}개가 함께 들어갑니다 — {mine.map((b) => (ruleKind(b.rule) === 'managed' ? groupLabel(b.name) : b.name)).join(', ')}
    </p>
  )
}

export function WafForm({ aclOptions, recentIds = [], accountId = '', onSubmit, submitting }) {
  const [action, setAction] = useState('create_acl') // 'create_acl' | 'add_waf_rules'
  const [form, setForm] = useState({ acl_name: '', default_action: 'allow', target_id: '', reason: '' })
  const [groups, setGroups] = useState([]) // 선택된 관리형 규칙 그룹 name[]
  const [wafRules, setWafRules] = useState([emptyWafRule()])

  const toggleGroup = (name) => setGroups((prev) => prev.includes(name) ? prev.filter((n) => n !== name) : [...prev, name])
  const updateWafRule = (i, patch) => setWafRules((prev) => prev.map((r, idx) => (idx === i ? { ...r, ...patch } : r)))
  const addWafRule = () => setWafRules((prev) => [...prev, emptyWafRule()])
  const removeWafRule = (i) => setWafRules((prev) => prev.filter((_, idx) => idx !== i))

  const reset = () => {
    setForm({ acl_name: '', default_action: 'allow', scope: 'REGIONAL', target_id: '', reason: '' })
    setGroups([])
    setWafRules([emptyWafRule()])
  }

  const submit = async () => {
    if (action === 'create_acl') {
      if (!form.acl_name.trim()) return alert('Web ACL 이름은 필수입니다')
      // 기본 액션이 '차단'이면 그 자체가 정책이므로 관리형 규칙 없이도 의미가 있다.
      // 반면 '허용' + 규칙 0개는 아무 요청도 걸러내지 않는 빈 껍데기라서 막는다.
      if (form.default_action !== 'block' && groups.length === 0) {
        return alert(
          '기본 액션이 "허용"이면 관리형 규칙을 최소 1개 선택해야 합니다.\n' +
          '규칙이 없으면 아무 요청도 차단하지 않는 Web ACL이 됩니다.\n\n' +
          '규칙 없이 만들려면 기본 액션을 "차단"으로 선택해주세요.'
        )
      }
      const ok = await onSubmit({
        resource_type: 'waf_web_acl', action: 'create_acl',
        title: form.acl_name.trim(), target_id: null,
        payload: {
          acl_name: form.acl_name.trim(),
          default_action: form.default_action,
          scope: form.scope,
          managed_rule_groups: groups,
        },
        reason: form.reason.trim() || null,
      })
      if (ok) reset()
      return
    }
    // add_waf_rules
    if (!form.target_id.trim()) return alert('대상 Web ACL을 선택해주세요')
    const selected = aclOptions.find((a) => a.resource_id === form.target_id.trim())
    const clean = wafRules.map((r) => {
      const base = { name: r.name.trim() }
      if (r.type === 'rate_limit') return { ...base, type: 'rate_limit', limit: Number(r.limit) || 2000 }
      if (r.type === 'string_match') return {
        ...base, type: 'string_match', field: r.field, position: r.position,
        header_name: r.field === 'header' ? r.header_name.trim() : null, pattern: r.pattern,
      }
      if (r.type === 'regex_match') return {
        ...base, type: 'regex_match', field: r.field,
        header_name: r.field === 'header' ? r.header_name.trim() : null, pattern: r.pattern,
      }
      const cidrs = (r.cidrs || '').split(',').map((c) => normalizeCidr(c)).filter(Boolean)
      return { ...base, type: 'ip_block', cidrs }
    }).filter((r) => r.name)
    if (clean.length === 0) return alert('규칙 이름을 최소 1개 이상 입력해주세요')
    if (clean.some((r) => r.type === 'ip_block' && r.cidrs.length === 0)) return alert('IP 차단 규칙은 CIDR을 최소 1개 입력해야 합니다')
    if (clean.some((r) => (r.type === 'string_match' || r.type === 'regex_match') && !(r.pattern || '').trim())) return alert('패턴 매칭 규칙은 패턴을 입력해야 합니다')
    if (clean.some((r) => (r.type === 'string_match' || r.type === 'regex_match') && r.field === 'header' && !r.header_name)) return alert('헤더 검사 규칙은 헤더 이름을 입력해야 합니다')

    const ok = await onSubmit({
      resource_type: 'waf_web_acl', action: 'add_waf_rules',
      title: selected?.resource_name || form.target_id.trim(),
      target_id: form.target_id.trim(),
      // 스코프는 사용자가 고르는 게 아니라 대상 ACL이 이미 가진 값이다.
      // 수집 시 CLOUDFRONT ACL은 region에 'CLOUDFRONT'로 표시해둔다.
      payload: {
        web_acl_name: selected?.resource_name || null,
        scope: selected?.region === 'CLOUDFRONT' ? 'CLOUDFRONT' : 'REGIONAL',
        rules: clean,
      },
      reason: form.reason.trim() || null,
    })
    if (ok) reset()
  }

  return (
    <>
      <div className="ac-filter-row">
        <button className={`ac-filter-btn ${action === 'create_acl' ? 'active' : ''}`} onClick={() => setAction('create_acl')}>신규 Web ACL 생성</button>
        <button className={`ac-filter-btn ${action === 'add_waf_rules' ? 'active' : ''}`} onClick={() => setAction('add_waf_rules')}>기존 Web ACL에 규칙 추가</button>
      </div>

      {action === 'create_acl' ? (
        <>
          <div className="ac-form-row">
            <div className="ac-field">
              <label className="ac-label">Web ACL 이름</label>
              <input className="ac-input" value={form.acl_name} onChange={(e) => setForm({ ...form, acl_name: e.target.value })} />
            </div>
            <div className="ac-field">
              <label className="ac-label">기본 액션</label>
              <select className="ac-input" value={form.default_action} onChange={(e) => setForm({ ...form, default_action: e.target.value })}>
                <option value="allow">허용 (Allow)</option>
                <option value="block">차단 (Block)</option>
              </select>
            </div>
          </div>
          <div className="ac-form-row">
            <div className="ac-field">
              <label className="ac-label">적용 범위 (Scope)</label>
              <select className="ac-input" value={form.scope} onChange={(e) => setForm({ ...form, scope: e.target.value })}>
                <option value="REGIONAL">리전 (ALB, API Gateway, AppSync)</option>
                <option value="CLOUDFRONT">글로벌 (CloudFront)</option>
              </select>
              <p className="ac-sub" style={{ marginTop: 6, marginBottom: 0 }}>
                {form.scope === 'CLOUDFRONT'
                  ? 'CloudFront용 Web ACL은 us-east-1에 생성됩니다. CloudFront 배포에만 연결할 수 있습니다.'
                  : '현재 리전에 생성됩니다. CloudFront에는 연결할 수 없습니다.'}
              </p>
            </div>
          </div>
          <div className="ac-card-title" style={{ fontSize: 13, marginTop: 16 }}>관리형 규칙 그룹 (선택)</div>
          <div className="ac-check-list">
            {WAF_MANAGED_RULE_GROUPS.map((g) => (
              <label key={g.name} className={`ac-check ${groups.includes(g.name) ? 'active' : ''}`}>
                <input type="checkbox" checked={groups.includes(g.name)} onChange={() => toggleGroup(g.name)} />
                <span>{g.label}</span>
              </label>
            ))}
          </div>
          <BaselineNote scope={form.scope || 'REGIONAL'} />
        </>
      ) : (
        <>
          <div className="ac-form-row">
            <div className="ac-field">
              <label className="ac-label">대상 Web ACL</label>
              {/* WAF는 VPC에 속하지 않으므로 계정 → Web ACL 두 단계로 끝난다.
                  ResourcePicker가 vpc_id 없는 종류를 알아서 그렇게 다룬다. */}
              <ResourcePicker options={aclOptions} value={form.target_id} recentIds={recentIds}
                accountId={accountId} label="Web ACL"
                onChange={(id) => setForm({ ...form, target_id: id })} />
            </div>
          </div>
          <div className="ac-card-title" style={{ fontSize: 13, marginTop: 16 }}>추가할 규칙</div>
          <div className="ac-waf-rules">
            {wafRules.map((r, i) => (
              <div key={i} className="ac-waf-rule">
                <div className="ac-form-row">
                  <div className="ac-field">
                    <label className="ac-label">유형</label>
                    <select className="ac-input" value={r.type} onChange={(e) => updateWafRule(i, { type: e.target.value })}>
                      <option value="ip_block">IP 차단</option>
                      <option value="rate_limit">요청 속도 제한</option>
                      <option value="string_match">문자열 매칭</option>
                      <option value="regex_match">정규식 매칭</option>
                    </select>
                  </div>
                  <div className="ac-field">
                    <label className="ac-label">규칙 이름</label>
                    <input className="ac-input" placeholder="예: block-bad-ips" value={r.name} onChange={(e) => updateWafRule(i, { name: e.target.value })} />
                  </div>
                </div>
                {r.type === 'ip_block' && (
                  <div className="ac-form-row">
                    <div className="ac-field">
                      <label className="ac-label">차단 CIDR (쉼표로 구분)</label>
                      <input className="ac-input" placeholder="1.2.3.4, 10.0.0.0/24" value={r.cidrs} onChange={(e) => updateWafRule(i, { cidrs: e.target.value })} />
                    </div>
                  </div>
                )}
                {r.type === 'rate_limit' && (
                  <div className="ac-form-row">
                    <div className="ac-field">
                      <label className="ac-label">5분당 요청 한도 (초과 시 차단)</label>
                      <input className="ac-input" type="number" placeholder="2000" value={r.limit} onChange={(e) => updateWafRule(i, { limit: e.target.value })} />
                    </div>
                  </div>
                )}
                {(r.type === 'string_match' || r.type === 'regex_match') && (
                  <>
                    <div className="ac-form-row">
                      <div className="ac-field">
                        <label className="ac-label">검사 대상</label>
                        <select className="ac-input" value={r.field} onChange={(e) => updateWafRule(i, { field: e.target.value })}>
                          {WAF_FIELDS.map((f) => <option key={f.key} value={f.key}>{f.label}</option>)}
                        </select>
                      </div>
                      {r.field === 'header' && (
                        <div className="ac-field">
                          <label className="ac-label">헤더 이름</label>
                          <input className="ac-input" placeholder="예: User-Agent" value={r.header_name} onChange={(e) => updateWafRule(i, { header_name: e.target.value })} />
                        </div>
                      )}
                      {r.type === 'string_match' && (
                        <div className="ac-field">
                          <label className="ac-label">조건</label>
                          <select className="ac-input" value={r.position} onChange={(e) => updateWafRule(i, { position: e.target.value })}>
                            {WAF_POSITIONS.map((p) => <option key={p.key} value={p.key}>{p.label}</option>)}
                          </select>
                        </div>
                      )}
                    </div>
                    <div className="ac-form-row">
                      <div className="ac-field">
                        <label className="ac-label">{r.type === 'regex_match' ? '정규식 패턴' : '문자열'}</label>
                        <input className="ac-input" placeholder={r.type === 'regex_match' ? '예: (?i)(union|select).*from' : "예: /admin"} value={r.pattern} onChange={(e) => updateWafRule(i, { pattern: e.target.value })} />
                      </div>
                    </div>
                  </>
                )}
                {wafRules.length > 1 && <button className="ac-btn ac-btn-secondary" onClick={() => removeWafRule(i)}>이 규칙 삭제</button>}
              </div>
            ))}
          </div>
          <button className="ac-btn ac-btn-secondary" onClick={addWafRule} style={{ marginTop: 8, marginBottom: 16 }}>+ 규칙 추가</button>
        </>
      )}

      <div className="ac-form-row">
        <div className="ac-field">
          <label className="ac-label">신청 사유</label>
          <input className="ac-input" value={form.reason} onChange={(e) => setForm({ ...form, reason: e.target.value })} />
        </div>
      </div>
      <button className="ac-btn" onClick={submit} disabled={submitting}>{submitting ? '신청 중...' : '신청하기'}</button>
    </>
  )
}

export function IamUserForm({ onSubmit, submitting }) {
  const [form, setForm] = useState({ user_name: '', policy_arn: IAM_READONLY_POLICIES[0].arn, issue_key: false, reason: '' })

  const reset = () => setForm({ user_name: '', policy_arn: IAM_READONLY_POLICIES[0].arn, issue_key: false, reason: '' })

  const submit = async () => {
    const userName = form.user_name.trim()
    if (!userName) return alert('계정 이름은 필수입니다')
    if (!/^[\w+=,.@-]+$/.test(userName)) return alert('계정 이름에 사용할 수 없는 문자가 있습니다 (영문/숫자/+=,.@- 만 허용)')
    if (!form.reason.trim()) return alert('신청 사유는 필수입니다 (승인자가 액세스키 발급 여부를 판단하는 근거로 사용됩니다)')

    const ok = await onSubmit({
      resource_type: 'iam_user', action: 'create_readonly_user',
      title: userName, target_id: null,
      // 신청자의 희망일 뿐이고, 실제 발급 여부는 승인자가 버튼으로 최종 결정한다.
      payload: { user_name: userName, policy_arn: form.policy_arn, issue_key: form.issue_key },
      reason: form.reason.trim(),
    })
    if (ok) reset()
  }

  return (
    <>
      <p className="ac-cred-note">읽기 전용 IAM 계정을 신청합니다. 승인자가 사유를 보고 액세스키 발급 여부를 결정합니다.</p>
      <div className="ac-form-row">
        <div className="ac-field">
          <label className="ac-label">계정 이름</label>
          <input className="ac-input" placeholder="예: readonly-hong" value={form.user_name} onChange={(e) => setForm({ ...form, user_name: e.target.value })} />
        </div>
        <div className="ac-field">
          <label className="ac-label">권한</label>
          <select className="ac-input" value={form.policy_arn} onChange={(e) => setForm({ ...form, policy_arn: e.target.value })}>
            {IAM_READONLY_POLICIES.map((p) => <option key={p.arn} value={p.arn}>{p.label}</option>)}
          </select>
        </div>
      </div>
      <div className="ac-form-row">
        <div className="ac-field">
          <label className="ac-label">
            <input type="checkbox" checked={form.issue_key} style={{ marginRight: 6 }}
              onChange={(e) => setForm({ ...form, issue_key: e.target.checked })} />
            액세스 키 발급도 함께 요청
          </label>
          <p className="ac-sub" style={{ marginTop: 6, marginBottom: 0 }}>
            {form.issue_key
              ? 'CLI·SDK로 접근할 때 필요합니다. Secret Key는 발급 직후 한 번만 표시됩니다.'
              : '콘솔 로그인만 필요하면 체크하지 않아도 됩니다. 나중에 다시 신청할 수 있습니다.'}
          </p>
        </div>
      </div>
      <div className="ac-form-row">
        <div className="ac-field">
          <label className="ac-label">신청 사유 (필수)</label>
          <input className="ac-input" placeholder="예: 배포 로그 확인용 3일간 필요" value={form.reason} onChange={(e) => setForm({ ...form, reason: e.target.value })} />
        </div>
      </div>
      <button className="ac-btn" onClick={submit} disabled={submitting}>{submitting ? '신청 중...' : '신청하기'}</button>
    </>
  )
}

