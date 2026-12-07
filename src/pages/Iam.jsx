import { useEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { supabase } from '../lib/supabase'
import { fetchRows } from '../lib/db'
import { requireUser } from '../lib/auth'
import { pendingChanged } from '../lib/pending'
import { notify, summarizePayload } from '../lib/discord'
import { ACTION_LABEL, envNeedsSuper } from '../lib/aws'
import ErrorBanner from '../components/ErrorBanner'
import Icon from '../components/Icon'
import {
  IAM_TYPES, IAM_ACTIONS, KD, DAYS, ENVIRONMENTS, whatOf, envLabel, envCan, envShort, fmtDay,
  ownPolicies, grantExpiry, toUsers, keyOf, kindOf, policyChoices, resolvePolicy, buildRequests,
  policyNeedsSuper, pendingMarks,
} from '../lib/iam'

// IAM 관리 — 계정이 가진 권한(환경 권한 · 정책)을 한곳에서 보고 빼고 넣는다.
//
// 방화벽 관리와 같은 틀이다. 같은 데이터를 네 가지 방식으로 본다:
// 목록 + 상세 / 전체 권한 한 표 / 환경 보드 / 권한 표.
// 어느 화면에서 고치든 고친 것은 한데 모이고, 아래 바에서 한 번에 신청한다.
//
// 여기서는 위험 · 주의를 판정하지 않는다. 그건 보안 점검 한 곳에서만 한다.

const VIEWS = [['split', '목록 + 상세', 'split'], ['all', '전체 권한', 'list'], ['board', '환경 보드', 'board'], ['matrix', '권한 표', 'grid']]
const VIEW_KEY = 'im_view'
const PAGE = 25 // 목록은 한 번에 25개씩 그린다
const WAITING = ['pending', 'awaiting_super']
const WORD = { env: '회수', pol: '떼기', inl: '삭제' }
const dayLabel = (v) => DAYS.find((d) => d[0] === v)?.[1] || ''

function ago(ts) {
  const m = Math.max(0, Math.round((Date.now() - Date.parse(ts)) / 60000))
  if (!Number.isFinite(m)) return ''
  if (m < 1) return '방금'
  if (m < 60) return `${m}분 전`
  const h = Math.round(m / 60)
  return h < 48 ? `${h}시간 전` : `${Math.round(h / 24)}일 전`
}

const markOf = (c, u) => c.marks.get(u.name)
// 계정 삭제를 담았거나 삭제 승인을 기다리는 계정은 더 고치지 못한다
const frozen = (c, u) => c.gone.has(u.name) || !!markOf(c, u)?.gone
const waitingOn = (c, u, kind, name) => {
  const m = markOf(c, u)
  return !!m && (m.gone || (kind === 'env' ? m.revoke.has(name) : kind === 'pol' ? m.detach.has(name) : m.inl.has(name)))
}
const addsOf = (c, u, kind) => c.adds.map((a, n) => [a, n]).filter(([a]) => a.user === u.name && (!kind || a.kind === kind))
const pendOf = (c, u, kind) => { const m = markOf(c, u); return m ? [...(kind !== 'pol' ? m.grant : []), ...(kind !== 'env' ? m.attach : [])] : [] }
const changed = (c, u) => c.gone.has(u.name) || [...c.dels].some((k) => k.startsWith(u.name + '|')) || c.adds.some((a) => a.user === u.name)
const formOn = (c, u, kind) => !!c.form && c.form.user === u.name && c.form.kind === kind
const userSub = (c, u) => (c.gone.has(u.name) ? '계정 삭제 예정' : markOf(c, u)?.gone ? '계정 삭제 승인 대기'
  : u.env.length ? u.env.map((x) => envShort(x.e)).join(' · ') : '환경 권한 없음')

function DelBtn({ c, k, gone, word }) {
  return gone
    ? <button className="fm-xb u" onClick={() => c.on.undo(k)} aria-label={`${word} 취소`} title={`${word} 취소`}><Icon name="undo" /></button>
    : <button className="fm-xb" onClick={() => c.on.del(k)} aria-label={word} title={word}><Icon name="trash" /></button>
}

// ── 권한 한 줄. wide = 구분 칸까지 있는 넓은 표(전체 권한) ──

function PermRow({ c, u, kind, name, label, mono, what, third, wide }) {
  const k = keyOf(u.name, kind, name)
  const dead = c.gone.has(u.name)
  const gone = dead || c.dels.has(k)
  const waiting = waitingOn(c, u, kind, name)
  return (
    <tr className={`fm-r ${gone ? 'gone' : ''}`}>
      {wide && <td><span className="im-kd">{kind === 'env' ? '환경 권한' : '정책'}</span></td>}
      <td>
        <span className={`fm-peer im-pn ${mono ? 'fm-mono' : ''}`}>{label}</span>
        {gone && <span className="fm-tag del">{dead ? '삭제 예정' : `${WORD[kind]} 예정`}</span>}
        {!gone && waiting && <span className="fm-tag wait">{markOf(c, u).gone ? '계정 삭제 승인 대기' : `${WORD[kind]} 승인 대기`}</span>}
      </td>
      <td><span className="fm-dim">{what}</span></td>
      <td>{third}</td>
      <td className="fm-x">{!dead && !waiting && <DelBtn c={c} k={k} gone={gone} word={kind === 'env' ? '권한 회수' : kind === 'pol' ? '정책 떼기' : '정책 삭제'} />}</td>
    </tr>
  )
}

const EnvRow = ({ c, u, x, wide }) => (
  <PermRow c={c} u={u} kind="env" name={x.e} label={envLabel(x.e)} what={envCan(x.e)} wide={wide}
    third={x.until ? `${fmtDay(x.until)}까지` : <span className="fm-dim">기한 없음</span>} />
)
const PolRow = ({ c, u, p, wide }) => (
  <PermRow c={c} u={u} kind={kindOf(p)} name={p.n} label={p.n} mono what={whatOf(p)} third={KD[p.k]} wide={wide} />
)

// 내가 방금 담은 추가(n = 담은 순번)와, 이미 신청해 승인을 기다리는 추가(n 없음)
function NewRow({ c, a, n, wide }) {
  const mine = n !== undefined
  const env = a.kind === 'env'
  return (
    <tr className={`fm-r ${mine ? 'fresh' : 'pend'}`}>
      {wide && <td><span className="im-kd">{env ? '환경 권한' : '정책'}</span></td>}
      <td>
        <span className={`im-pn ${env ? '' : 'fm-mono'}`}>{env ? envLabel(a.name) : a.name}</span>
        <span className={`fm-tag ${mine ? 'new' : 'wait'}`}>{mine ? '추가 예정' : env ? '부여 승인 대기' : '붙이기 승인 대기'}</span>
      </td>
      <td><span className="fm-dim">{env ? envCan(a.name) : whatOf({ n: a.name, k: a.k })}</span></td>
      <td>
        {env
          ? (mine ? (a.days ? `${dayLabel(a.days)} 동안` : <span className="fm-dim">기한 없음</span>)
            : a.until ? `${fmtDay(a.until)}까지` : <span className="fm-dim">기한 없음</span>)
          : KD[a.k]}
      </td>
      <td className="fm-x">
        {mine && <button className="fm-xb u" onClick={() => c.on.unadd(n)} aria-label="추가 취소" title="추가 취소"><Icon name="undo" /></button>}
      </td>
    </tr>
  )
}

function EnvForm({ c, u }) {
  // 이미 가졌거나, 담았거나, 승인을 기다리는 환경은 고르는 목록에서 뺀다
  const taken = new Set([...u.env.map((x) => x.e), ...addsOf(c, u, 'env').map(([a]) => a.name), ...(markOf(c, u)?.grant || []).map((g) => g.name)])
  const free = ENVIRONMENTS.filter((e) => !taken.has(e.key))
  const [env, setEnv] = useState(free[0]?.key || '')
  const [days, setDays] = useState('7')
  if (!free.length) {
    return (
      <div className="fm-form">
        <div className="err im-note">줄 수 있는 환경 권한은 이미 다 가지고 있습니다.</div>
        <button className="fm-btn sm" onClick={c.on.cancel}>닫기</button>
      </div>
    )
  }
  return (
    <div className="fm-form">
      <label>환경
        <select className="w-m" value={env} onChange={(e) => setEnv(e.target.value)}>
          {free.map((e) => <option key={e.key} value={e.key}>{e.label}{e.needsSuper ? ' — 최고 관리자 승인' : ''}</option>)}
        </select>
      </label>
      <label>사용 기간
        <select className="w-s" value={days} onChange={(e) => setDays(e.target.value)}>
          {DAYS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
      </label>
      <button className="fm-btn pri sm" onClick={() => c.on.add({ user: u.name, kind: 'env', name: env, days })}>담기</button>
      <button className="fm-btn sm" onClick={c.on.cancel}>취소</button>
    </div>
  )
}

function PolForm({ c, u }) {
  const [text, setText] = useState('')
  const [err, setErr] = useState('')
  const save = () => {
    const res = resolvePolicy(text, c.own)
    if (res.error) return setErr(res.error)
    if (u.pol.some((p) => p.k !== 'inline' && p.n === res.name)) return setErr('이미 붙어 있는 정책입니다')
    if (addsOf(c, u, 'pol').some(([a]) => a.name === res.name)) return setErr('이미 담은 정책입니다')
    if ((markOf(c, u)?.attach || []).some((a) => a.name === res.name)) return setErr('이미 신청해서 승인을 기다리는 정책입니다')
    c.on.add({ user: u.name, kind: 'pol', name: res.name, arn: res.arn, k: res.k })
  }
  const id = `im-pol-${u.id}`
  return (
    <div className="fm-form">
      <label>붙일 정책
        <input className="w-l" list={id} autoFocus placeholder="정책 이름 또는 주소(ARN)" value={text}
          onChange={(e) => { setText(e.target.value); setErr('') }} onKeyDown={(e) => { if (e.key === 'Enter') save() }} />
        <datalist id={id}>{c.choices.map((n) => <option key={n} value={n} />)}</datalist>
      </label>
      <button className="fm-btn pri sm" onClick={save}>담기</button>
      <button className="fm-btn sm" onClick={c.on.cancel}>취소</button>
      <div className="err im-note">목록에서 고르거나 이름을 직접 넣습니다. 직접 만든 정책이 아니면 AWS 관리형 정책으로 봅니다.</div>
      {err && <div className="err">{err}</div>}
    </div>
  )
}

const KindForm = ({ c, u, kind }) => (kind === 'env' ? <EnvForm c={c} u={u} /> : <PolForm c={c} u={u} />)

function More({ c }) {
  const left = c.total - c.list.length
  return left > 0 ? <button className="fm-more" onClick={c.on.more}>더 보기 · {left}개 남음</button> : null
}

// ── 1 목록 + 상세 ──

function Section({ c, u, kind }) {
  const env = kind === 'env'
  const mine = addsOf(c, u, kind), pend = pendOf(c, u, kind)
  const count = env ? u.env.length : u.pol.length
  return (
    <div className="fm-sec">
      <div className="fm-sh">
        <h3><Icon name={env ? 'key' : 'doc'} />{env ? '환경 권한' : '붙은 정책'} <span className="n">{count}</span></h3>
        <p>{env ? '그 환경의 역할을 맡아 1시간짜리 임시 키를 받습니다' : '이 계정에 바로 붙어 있는 권한 묶음'}</p>
      </div>
      <div className="fm-rules">
        <div className="fm-rw">
          <table>
            <thead><tr><th>{env ? '환경' : '정책'}</th><th>할 수 있는 일</th><th>{env ? '기한' : '종류'}</th><th></th></tr></thead>
            <tbody>
              {env ? u.env.map((x) => <EnvRow key={x.e} c={c} u={u} x={x} />) : u.pol.map((p) => <PolRow key={`${p.k}${p.n}`} c={c} u={u} p={p} />)}
              {pend.map((a, i) => <NewRow key={`p${i}`} c={c} a={a} />)}
              {mine.map(([a, n]) => <NewRow key={`n${n}`} c={c} a={a} n={n} />)}
              {count + mine.length + pend.length === 0 && <tr><td colSpan={4} className="fm-nil">{env ? '환경 권한이 없습니다' : '붙은 정책이 없습니다'}</td></tr>}
            </tbody>
          </table>
        </div>
        {!frozen(c, u) && (formOn(c, u, kind)
          ? <KindForm c={c} u={u} kind={kind} />
          : <button className="fm-addrow" onClick={() => c.on.form(u.name, kind)}><Icon name="plus" />{env ? '환경 권한 추가' : '정책 붙이기'}</button>)}
      </div>
    </div>
  )
}

function Split({ c }) {
  const u = c.users.find((x) => x.name === c.sel)
  const finds = u ? c.finds.get(u.name) || 0 : 0
  return (
    <>
      <section className="fm-card">
        <div className="fm-lb">
          {c.list.map((x) => (
            <button key={x.id} className={`fm-it ${x.name === c.sel ? 'on' : ''} ${c.gone.has(x.name) ? 'dead' : ''}`} onClick={() => c.on.open(x.name)}>
              <span className="fm-tile"><Icon name="user" /></span>
              <span className="fm-tx"><span className="fm-nm">{x.name}</span><span className="fm-sb">{userSub(c, x)}</span></span>
              {changed(c, x) && <span className="fm-dot" title="신청 안 한 변경이 있습니다" />}
              <span className="fm-cnt"><Icon name="key" /><b>{x.env.length}</b><Icon name="doc" /><b>{x.pol.length}</b></span>
            </button>
          ))}
          {c.total === 0 && <div className="fm-nil">조건에 맞는 계정이 없습니다</div>}
          <More c={c} />
        </div>
        <div className="fm-lf">{c.users.length}개 중 {c.total}개</div>
      </section>
      <section className="fm-card">
        <div className="fm-scroll">
          {u ? (
            <>
              <button className="fm-btn sm fm-back" onClick={c.on.back}><Icon name="back" />목록</button>
              <div className="fm-dh">
                <span className="fm-tile"><Icon name="user" /></span>
                <div style={{ minWidth: 0 }}>
                  <h2>{u.name}</h2>
                  {u.arn && (
                    <div className="fm-idline">
                      <span className="fm-mono">{u.arn}</span>
                      <button onClick={() => c.on.copy(u.arn)} aria-label="ARN 복사" title="ARN 복사"><Icon name="copy" /></button>
                    </div>
                  )}
                  <div className="fm-chips">
                    {u.made && <span className="fm-chip"><b>만든 날</b>{u.made}</span>}
                    <span className="fm-chip"><b>환경 권한</b>{u.env.length}</span>
                    <span className="fm-chip"><b>정책</b>{u.pol.length}</span>
                    {u.groups.length > 0 && <span className="fm-chip"><b>다른 그룹</b>{u.groups.join(', ')}</span>}
                    {finds > 0 && <button className="fm-chip im-lk" onClick={c.on.scan}>보안 점검 결과 {finds}건 보기<Icon name="arrow" /></button>}
                  </div>
                </div>
                {!frozen(c, u) && (
                  <div className="im-acts">
                    <button className="fm-btn sm im-dng" onClick={() => c.on.gone(u.name)}><Icon name="trash" />계정 삭제</button>
                  </div>
                )}
              </div>
              {c.gone.has(u.name) && (
                <div className="im-banner">
                  <Icon name="trash" />이 계정을 지우는 것으로 담았습니다. 액세스 키와 붙은 정책도 함께 없어집니다.
                  <button className="fm-btn sm" onClick={() => c.on.ungone(u.name)}><Icon name="undo" />취소</button>
                </div>
              )}
              {!c.gone.has(u.name) && markOf(c, u)?.gone && (
                <div className="im-banner wait"><Icon name="clock" />이 계정은 삭제 신청이 승인을 기다리고 있습니다.</div>
              )}
              <Section c={c} u={u} kind="env" />
              <Section c={c} u={u} kind="pol" />
              <div className="fm-pad-b" />
            </>
          ) : <div className="fm-nil">왼쪽에서 계정을 고르세요</div>}
        </div>
      </section>
    </>
  )
}

// ── 2 전체 권한 한 표: 계정을 누르지 않아도 권한이 다 펼쳐져 있다. 찾으면 걸리는 권한만 남는다 ──

function All({ c }) {
  const q = c.q.toLowerCase()
  return (
    <section className="fm-card">
      <div className="fm-scroll">
        <table className="fm-all">
          <thead><tr><th>구분</th><th>권한</th><th>할 수 있는 일</th><th>기한 · 종류</th><th></th></tr></thead>
          {c.list.map((u) => {
            const whole = !q || u.name.toLowerCase().includes(q)
            const f = ['env', 'pol'].find((k) => formOn(c, u, k))
            return (
              <tbody key={u.id}>
                <tr className="fm-gh">
                  <td colSpan={5}>
                    <div className="in">
                      <span className="fm-tile s"><Icon name="user" /></span>
                      <button className="nmb" onClick={() => c.on.open(u.name)}>{u.name}</button>
                      <span className="sbt">{userSub(c, u)}</span>
                      {changed(c, u) && <span className="fm-dot" />}
                      <span className="fm-sp" />
                      {c.gone.has(u.name) && <button className="fm-btn lnk sm" onClick={() => c.on.ungone(u.name)}><Icon name="undo" />삭제 취소</button>}
                      {!frozen(c, u) && (
                        <>
                          <button className="fm-btn lnk sm" onClick={() => c.on.form(u.name, 'env')}><Icon name="plus" />환경 권한</button>
                          <button className="fm-btn lnk sm" onClick={() => c.on.form(u.name, 'pol')}><Icon name="plus" />정책</button>
                        </>
                      )}
                    </div>
                  </td>
                </tr>
                {f && !frozen(c, u) && <tr><td colSpan={5} className="fm-form-td"><KindForm c={c} u={u} kind={f} /></td></tr>}
                {u.env.map((x) => (whole || `${envLabel(x.e)} env-${x.e}`.toLowerCase().includes(q) ? <EnvRow key={`e${x.e}`} c={c} u={u} x={x} wide /> : null))}
                {u.pol.map((p) => (whole || `${p.n} ${whatOf(p)} ${KD[p.k]}`.toLowerCase().includes(q) ? <PolRow key={`${p.k}${p.n}`} c={c} u={u} p={p} wide /> : null))}
                {pendOf(c, u).map((a, i) => <NewRow key={`p${i}`} c={c} a={a} wide />)}
                {addsOf(c, u).map(([a, n]) => <NewRow key={`n${n}`} c={c} a={a} n={n} wide />)}
              </tbody>
            )
          })}
          {c.total === 0 && <tbody><tr><td colSpan={5} className="fm-nil">조건에 맞는 권한이 없습니다</td></tr></tbody>}
        </table>
        <More c={c} />
        <div className="fm-pad-b" />
      </div>
    </section>
  )
}

// ── 3 환경 보드: 환경마다 세로줄, 계정은 카드. 그 환경에 누가 들어갈 수 있는지 ──

function Board({ c }) {
  const card = (u, e) => {
    const x = u.env.find((v) => v.e === e)
    const k = keyOf(u.name, 'env', e)
    const dead = c.gone.has(u.name)
    const gone = !!x && (dead || c.dels.has(k))
    const waiting = !!x && waitingOn(c, u, 'env', e)
    return (
      <div className="fm-gc" key={u.id}>
        <div className="fm-gch">
          <span className="fm-tile"><Icon name="user" /></span>
          <span className="fm-tx">
            <span className="fm-nm">{u.name}</span>
            <span className="fm-sb">
              {dead ? '계정 삭제 예정' : markOf(c, u)?.gone ? '계정 삭제 승인 대기' : !x ? '환경 권한 없음'
                : gone ? '회수 예정' : waiting ? '회수 승인 대기' : x.until ? `${fmtDay(x.until)}까지` : '기한 없음'}
            </span>
          </span>
          {changed(c, u) && <span className="fm-dot" />}
          {x && !dead && !waiting && <DelBtn c={c} k={k} gone={gone} word="권한 회수" />}
        </div>
        {u.pol.map((p) => {
          const pk = keyOf(u.name, kindOf(p), p.n)
          const pgone = dead || c.dels.has(pk)
          const pwait = waitingOn(c, u, kindOf(p), p.n)
          return (
            <div className={`fm-ln ${pgone ? 'gone' : ''}`} key={`${p.k}${p.n}`}>
              <span className="fm-peer fm-mono" title={p.n}>{p.n}</span>
              {!pgone && pwait && <span className="fm-tag wait">승인 대기</span>}
              {!dead && !pwait && <DelBtn c={c} k={pk} gone={pgone} word={p.k === 'inline' ? '정책 삭제' : '정책 떼기'} />}
            </div>
          )
        })}
        {formOn(c, u, 'env') && c.form.at === e && <EnvForm c={c} u={u} />}
        <div className="fm-gcf">
          <span>정책 {u.pol.length}</span><span className="fm-sp" />
          {!frozen(c, u) && <button className="fm-btn lnk sm" onClick={() => c.on.form(u.name, 'env', e)}><Icon name="plus" />환경</button>}
          <button className="fm-btn lnk sm" onClick={() => c.on.open(u.name)}>열기<Icon name="arrow" /></button>
        </div>
      </div>
    )
  }
  const col = (e, title, items) => (
    <div className="fm-col" key={e}>
      <div className="fm-colh"><Icon name={e === '-' ? 'user' : 'key'} />{title}<span>{items.length}</span></div>
      {items.map((u) => card(u, e))}
      {c.list.flatMap((u) => [
        ...pendOf(c, u, 'env').filter((a) => a.name === e).map((a, i) => (
          <div className="fm-gc" key={`p${u.id}${i}`}><div className="fm-ln pend im-solo"><span className="fm-peer">{u.name}</span><span className="fm-tag wait">부여 승인 대기</span></div></div>
        )),
        ...addsOf(c, u, 'env').filter(([a]) => a.name === e).map(([, n]) => (
          <div className="fm-gc" key={`n${n}`}>
            <div className="fm-ln fresh im-solo">
              <span className="fm-peer">{u.name}</span><span className="fm-tag new">추가 예정</span>
              <button className="fm-xb u" onClick={() => c.on.unadd(n)} aria-label="추가 취소"><Icon name="undo" /></button>
            </div>
          </div>
        )),
      ])}
      {items.length === 0 && <div className="fm-nil">아무도 없습니다</div>}
    </div>
  )
  return (
    <div className="fm-board">
      {c.envs.map((e) => col(e, envLabel(e), c.list.filter((u) => u.env.some((x) => x.e === e))))}
      {col('-', '환경 권한 없음', c.list.filter((u) => !u.env.length))}
      {c.total > c.list.length && <div className="fm-col"><More c={c} /></div>}
    </div>
  )
}

// ── 4 권한 표: 세로는 계정, 가로는 환경과 정책. 누가 무엇을 갖고 있는지 ──

function Matrix({ c }) {
  const pols = useMemo(() => {
    const freq = {}
    for (const u of c.users) for (const p of u.pol) freq[p.n] = (freq[p.n] || 0) + 1
    // 많이 붙은 정책 순으로 열두 개까지 — 나머지는 계정을 열어서 본다
    return Object.keys(freq).sort((a, b) => freq[b] - freq[a] || a.localeCompare(b)).slice(0, 12)
  }, [c.users])
  const cell = (u, kind, name, has, cls, label, title) => {
    const mine = c.adds.some((a) => a.user === u.name && a.kind === (kind === 'inl' ? 'pol' : kind) && a.name === name)
    if (mine) return <button className="fm-cell ca" onClick={() => c.on.open(u.name)}>추가 예정</button>
    if (!has) return <span className="fm-empty">·</span>
    const dead = c.gone.has(u.name), gone = dead || c.dels.has(keyOf(u.name, kind, name))
    return (
      <button className={`fm-cell ${gone ? 'cd' : cls}`} onClick={() => c.on.open(u.name)} title={title}>
        {dead ? '삭제 예정' : gone ? `${WORD[kind]} 예정` : label}
      </button>
    )
  }
  return (
    <section className="fm-card">
      <div className="fm-legend">
        <span><i className="fm-cell c1">있음</i>환경 권한</span>
        <span><i className="fm-cell c2">붙음</i>AWS 관리형 정책</span>
        <span><i className="fm-cell c3">붙음</i>직접 만든 · 직접 쓴 정책</span>
        <span><i className="fm-cell cd">예정</i>빼기로 담은 것</span>
        <span className="fm-sp" /><span>칸을 누르면 그 계정이 열립니다</span>
      </div>
      <div className="fm-scroll">
        <table className="fm-mx">
          <thead>
            <tr>
              <th>계정</th>
              {c.envs.map((e) => <th key={e}><b>{envShort(e)}</b>env-{e}</th>)}
              {pols.map((n) => <th key={n} title={n}><b>{n.replace(/^Amazon/, '').replace(/Access$/, '')}</b>{whatOf({ n, k: c.own.has(n) ? 'own' : 'aws' })}</th>)}
            </tr>
          </thead>
          <tbody>
            {c.list.map((u) => (
              <tr className="fm-r" key={u.id}>
                <td>
                  <button className="gn" onClick={() => c.on.open(u.name)}>
                    <span className="fm-tile s"><Icon name="user" /></span>
                    <span className="fm-tx"><span className="fm-nm">{u.name}</span></span>
                    {changed(c, u) && <span className="fm-dot" />}
                  </button>
                </td>
                {c.envs.map((e) => {
                  const x = u.env.find((v) => v.e === e)
                  return <td key={e}>{cell(u, 'env', e, !!x, 'c1', x?.until ? `~${fmtDay(x.until).replace('월 ', '/').replace('일', '')}` : '있음', x?.until ? `${fmtDay(x.until)}까지` : '기한 없음')}</td>
                })}
                {pols.map((n) => {
                  const p = u.pol.find((v) => v.n === n)
                  return <td key={n}>{cell(u, p ? kindOf(p) : 'pol', n, !!p, p?.k === 'aws' ? 'c2' : 'c3', '붙음', p ? KD[p.k] : '')}</td>
                })}
              </tr>
            ))}
            {c.total === 0 && <tr><td colSpan={1 + c.envs.length + pols.length} className="fm-nil">조건에 맞는 계정이 없습니다</td></tr>}
          </tbody>
        </table>
        <More c={c} />
        <div className="fm-pad-b" />
      </div>
    </section>
  )
}

// ── 신청 확인 창 ──

function Review({ items, total, busy, onClose, onSubmit }) {
  const [reason, setReason] = useState('')
  const supers = items.some((x) => x.reqs.some((r) => r.super))
  const go = () => { if (reason.trim() && !busy) onSubmit(reason.trim()) }
  return (
    <div className="fm-mask" onClick={(e) => { if (e.target === e.currentTarget && !busy) onClose() }}>
      <div className="fm-dlg" role="dialog" aria-label="변경 신청">
        <h3>변경 신청</h3>
        <p>
          계정 {items.length}개의 변경 {total}건을 한 번에 신청합니다. 승인되면 AWS에 반영됩니다.
          {supers && ' 정책 붙이기 · 떼기와 계정 삭제는 최고 관리자가 승인합니다.'}
        </p>
        {items.map(({ u, dead, dels, adds }) => (
          <div className="fm-cg" key={u.id}>
            <h4>{u.name}</h4>
            {dead && <div><span className="fm-tag del">계정 삭제</span>액세스 키와 붙은 정책도 함께 없어집니다 <span className="fm-dim">· 최고 관리자 승인</span></div>}
            {dels.map(([kind, name], i) => (
              <div key={`d${i}`}>
                <span className="fm-tag del">{WORD[kind]}</span>
                <span className={kind === 'env' ? '' : 'fm-mono'}>{kind === 'env' ? envLabel(name) : name}</span>
                {kind !== 'env' && <span className="fm-dim">{kind === 'inl' ? '· 되돌릴 수 없음 ' : ''}· 최고 관리자 승인</span>}
              </div>
            ))}
            {adds.map((a, i) => (
              <div key={`a${i}`}>
                <span className="fm-tag new">{a.kind === 'env' ? '부여' : '붙이기'}</span>
                <span className={a.kind === 'env' ? '' : 'fm-mono'}>{a.kind === 'env' ? envLabel(a.name) : a.name}</span>
                <span className="fm-dim">
                  {a.kind === 'env'
                    ? `· ${a.days ? `${dayLabel(a.days)} 뒤 자동 회수` : '기한 없음'}${envNeedsSuper(a.name) ? ' · 최고 관리자 승인' : ''}`
                    : `· ${whatOf({ n: a.name, k: a.k })} · 최고 관리자 승인`}
                </span>
              </div>
            ))}
          </div>
        ))}
        <label htmlFor="im-why">사유</label>
        <input id="im-why" autoFocus placeholder="예: 프로젝트 종료로 권한 정리" value={reason}
          onChange={(e) => setReason(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter') go() }} />
        <div className="ft">
          <button className="fm-btn" onClick={onClose} disabled={busy}>돌아가기</button>
          <button className="fm-btn pri" onClick={go} disabled={busy || !reason.trim()}>{busy ? '신청 중...' : '신청'}</button>
        </div>
      </div>
    </div>
  )
}

export default function Iam() {
  const nav = useNavigate()
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [users, setUsers] = useState([])
  const [own, setOwn] = useState(new Map())
  const [marks, setMarks] = useState(new Map())
  const [finds, setFinds] = useState(new Map())
  const [view, setView] = useState(() => {
    try { const v = localStorage.getItem(VIEW_KEY); return VIEWS.some(([k]) => k === v) ? v : 'split' } catch { return 'split' }
  })
  const [seg, setSeg] = useState('all')
  const [pol, setPol] = useState('')
  const [q, setQ] = useState('')
  const [sel, setSel] = useState(null)
  const [detail, setDetail] = useState(false) // 좁은 화면에서 목록 대신 상세를 보여 주는 중
  const [form, setForm] = useState(null)      // 추가 양식이 열린 자리 { user, kind, at }
  const [dels, setDels] = useState([])        // 뺄 권한 — '계정|종류|이름'
  const [adds, setAdds] = useState([])        // 넣을 권한 — { user, kind, name, days | arn, k }
  const [gone, setGone] = useState([])        // 지울 계정
  const [limit, setLimit] = useState(PAGE)
  const [reviewing, setReviewing] = useState(false)
  const [busy, setBusy] = useState(false)
  const [toast, setToast] = useState('')

  const fetchAll = async () => {
    setLoading(true)
    const [s, n, p, g, f] = await Promise.all([
      fetchRows(supabase.from('aws_resource_snapshots').select('*').in('resource_type', IAM_TYPES)
        .order('collected_at', { ascending: false }), 'IAM 계정 · 정책 목록'),
      fetchRows(supabase.from('aws_resource_seen').select('*').in('resource_type', IAM_TYPES), '리소스 확인 기록'),
      fetchRows(supabase.from('aws_requests').select('id, action, payload, status')
        .in('action', IAM_ACTIONS).in('status', WAITING).limit(500), '승인 대기 신청'),
      fetchRows(supabase.from('aws_requests').select('action, payload, status, expired_at')
        .eq('action', 'grant_env_access').eq('status', 'applied').limit(1000), '환경 권한 기한'),
      fetchRows(supabase.from('scan_findings').select('resource_arn, resolved_at').is('resolved_at', null).limit(5000), '보안 점검 결과'),
    ])
    const mine = ownPolicies(s.rows, n.rows)
    setOwn(mine)
    setUsers(toUsers(s.rows, n.rows, mine, grantExpiry(g.rows)))
    setMarks(pendingMarks(p.rows))
    // 계정에 걸린 점검 결과 수 — 판정은 보안 점검 화면이 하고, 여기는 몇 건인지만 알려 준다
    const cnt = new Map()
    for (const x of f.rows) {
      const name = /:user\/(?:.*\/)?([^/]+)$/.exec(x.resource_arn || '')?.[1]
      if (name) cnt.set(name, (cnt.get(name) || 0) + 1)
    }
    setFinds(cnt)
    setError(s.error || n.error || p.error || g.error || f.error)
    setLoading(false)
  }
  useEffect(() => { fetchAll() }, [])

  useEffect(() => {
    if (!toast) return undefined
    const t = setTimeout(() => setToast(''), 2600)
    return () => clearTimeout(t)
  }, [toast])

  const list = useMemo(() => {
    const k = q.trim().toLowerCase()
    const hay = (u) => `${u.name} ${u.env.map((x) => `${envLabel(x.e)} env-${x.e}`).join(' ')} ${u.pol.map((p) => `${p.n} ${whatOf(p)} ${KD[p.k]}`).join(' ')}`.toLowerCase()
    return users.filter((u) => (seg === 'all' || (seg === 'env') === (u.env.length > 0)) && (!pol || u.pol.some((p) => p.n === pol)) && (!k || hay(u).includes(k)))
  }, [users, seg, pol, q])
  // 거르는 조건이 바뀌면 처음 25개부터 다시 그린다
  useEffect(() => { setLimit(PAGE) }, [seg, pol, q, view])

  // 고른 것이 걸러져 사라졌으면 맨 위 것을 연다(좁은 화면에서 상세를 보는 중에는 그대로 둔다)
  const cur = list.some((u) => u.name === sel) || detail ? sel : list[0]?.name ?? null
  const choices = useMemo(() => policyChoices(users, own), [users, own])
  // 가로줄로 세울 환경 — 정해 둔 환경에, 계정이 실제로 들어 있는 그 밖의 환경을 더한다
  const envs = useMemo(() => [...new Set([...ENVIRONMENTS.map((e) => e.key), ...users.flatMap((u) => u.env.map((x) => x.e))])], [users])

  const pickView = (v) => {
    setView(v); setForm(null)
    try { localStorage.setItem(VIEW_KEY, v) } catch { /* 저장이 안 돼도 이번 화면에서는 바뀐다 */ }
  }

  const c = {
    users, list: list.slice(0, limit), total: list.length, q: q.trim(), sel: cur, form, marks, own, choices, finds, envs,
    dels: new Set(dels), adds, gone: new Set(gone),
    on: {
      open: (name) => { setSel(name); setForm(null); setDetail(true); if (view !== 'split') pickView('split') },
      back: () => setDetail(false),
      del: (k) => setDels((v) => [...v, k]),
      undo: (k) => setDels((v) => v.filter((x) => x !== k)),
      unadd: (n) => setAdds((v) => v.filter((_, i) => i !== n)),
      form: (user, kind, at) => setForm({ user, kind, at }),
      cancel: () => setForm(null),
      add: (a) => { setAdds((v) => [...v, a]); setForm(null) },
      // 계정을 지우기로 하면 그 계정에 담아 둔 다른 변경은 뜻이 없어진다
      gone: (name) => { setGone((v) => [...v, name]); setDels((v) => v.filter((k) => !k.startsWith(name + '|'))); setAdds((v) => v.filter((a) => a.user !== name)); setForm(null) },
      ungone: (name) => setGone((v) => v.filter((x) => x !== name)),
      more: () => setLimit((v) => v + PAGE),
      copy: (text) => { navigator.clipboard?.writeText(text).catch(() => {}); setToast('ARN을 복사했습니다') },
      scan: () => nav('/scan'),
    },
  }

  // 신청 확인 창에 보여 줄 묶음 — 계정마다 뺄 것 · 넣을 것과, 거기서 나가는 신청
  const items = useMemo(() => users
    .filter((u) => gone.includes(u.name) || dels.some((k) => k.startsWith(u.name + '|')) || adds.some((a) => a.user === u.name))
    .map((u) => ({
      u,
      dead: gone.includes(u.name),
      dels: dels.filter((k) => k.startsWith(u.name + '|')).map((k) => k.split('|').slice(1)),
      adds: adds.filter((a) => a.user === u.name),
      reqs: buildRequests([u], dels, adds, gone).map((r) => ({
        ...r,
        super: r.action === 'delete_iam_user' || policyNeedsSuper(r.action) || (r.action === 'grant_env_access' && envNeedsSuper(r.payload.environment)),
      })),
    })), [users, dels, adds, gone])

  const submit = async (reason) => {
    setBusy(true)
    let me
    try {
      me = await requireUser()
    } catch (e) {
      setBusy(false); alert(e.message); return
    }
    const failed = []
    const okDels = new Set(), okAdds = new Set(), okGone = new Set()
    for (const { u, reqs } of items) {
      for (const r of reqs) {
        const { error: err } = await supabase.from('aws_requests').insert({
          resource_type: r.resource_type, action: r.action, title: r.title, target_id: r.target_id,
          payload: r.payload, reason, status: 'pending', requester_id: me.id, requester_email: me.email,
        })
        if (err) { failed.push(`${u.name} (${ACTION_LABEL[r.action] || r.action}): ${err.message}`); continue }
        r.src.dels.forEach((k) => okDels.add(k))
        r.src.adds.forEach((a) => okAdds.add(a))
        if (r.src.gone) okGone.add(r.src.gone)
        const detailText = summarizePayload(r.action, r.payload)
        notify(`📋 **새 신청 접수**\n${ACTION_LABEL[r.action] || r.action}: ${u.name}\n신청자: ${me.email}${detailText ? `\n내용: ${detailText}` : ''}\n사유: ${reason}`)
      }
    }
    // 접수된 것만 비운다. 실패한 것은 그대로 남겨 다시 신청할 수 있게 한다.
    setDels((v) => v.filter((k) => !okDels.has(k)))
    setAdds((v) => v.filter((a) => !okAdds.has(a)))
    setGone((v) => v.filter((x) => !okGone.has(x)))
    setBusy(false)
    setReviewing(false)
    pendingChanged()
    await fetchAll()
    if (failed.length) alert(`신청하지 못한 것이 있습니다.\n\n${failed.join('\n')}`)
    else setToast('신청했습니다 — 승인되면 적용됩니다')
  }

  const count = (k) => users.filter((u) => k === 'all' || (k === 'env') === (u.env.length > 0)).length
  const polNames = [...new Set(users.flatMap((u) => u.pol.map((p) => p.n)))].sort()
  const latest = users.reduce((m, u) => (u.at && (!m || u.at > m) ? u.at : m), null)
  const changes = dels.length + adds.length + gone.length
  const ViewOf = { split: Split, all: All, board: Board, matrix: Matrix }[view]

  return (
    <div className={`fm ${detail ? 'is-detail' : ''}`}>
      <header className="fm-top">
        <h1>IAM 관리</h1>
        {latest && <p><Icon name="clock" />{ago(latest)}에 AWS에서 읽어 옴</p>}
        <span className="fm-sp" />
        <button className="fm-btn pri" onClick={() => nav('/request/iam')}><Icon name="plus" />새 계정</button>
      </header>

      <ErrorBanner message={error} onRetry={fetchAll} />

      <div className="fm-bar">
        <div className="fm-seg">
          {[['all', '전체'], ['env', '환경 권한 있음'], ['none', '환경 권한 없음']].map(([k, l]) => (
            <button key={k} className={seg === k ? 'on' : ''} onClick={() => setSeg(k)}>{l}<span>{count(k)}</span></button>
          ))}
        </div>
        <label className="fm-inp">
          <Icon name="search" />
          <input placeholder="계정, 정책, 환경으로 찾기" aria-label="찾기" value={q} onChange={(e) => setQ(e.target.value)} />
        </label>
        <select className="fm-sel" aria-label="정책으로 거르기" value={pol} onChange={(e) => setPol(e.target.value)}>
          <option value="">모든 정책</option>
          {polNames.map((n) => <option key={n}>{n}</option>)}
        </select>
        <span className="fm-sp" />
        <div className="fm-seg fm-views" role="group" aria-label="보는 방식">
          {VIEWS.map(([k, l, i]) => (
            <button key={k} className={view === k ? 'on' : ''} title={l} onClick={() => pickView(k)}><Icon name={i} /><b>{l}</b></button>
          ))}
        </div>
      </div>

      <div className={`fm-work v-${view}`}>
        {loading && users.length === 0
          ? <section className="fm-card"><div className="fm-nil">불러오는 중...</div></section>
          : <ViewOf c={c} />}
      </div>

      {changes > 0 && !reviewing && (
        <div className="fm-tray">
          <b>변경 {changes}건</b>
          <span>{[dels.length && `빼기 ${dels.length}`, adds.length && `넣기 ${adds.length}`, gone.length && `계정 삭제 ${gone.length}`].filter(Boolean).join(' · ')}</span>
          <button className="no" onClick={() => { setDels([]); setAdds([]); setGone([]) }}>모두 취소</button>
          <button className="go" onClick={() => setReviewing(true)}>내용 확인하고 신청</button>
        </div>
      )}
      {reviewing && <Review items={items} total={changes} busy={busy} onClose={() => setReviewing(false)} onSubmit={submit} />}
      {toast && <div className="fm-toast" role="status">{toast}</div>}
    </div>
  )
}
