import { useState, useRef, useEffect } from 'react'
import { callFunction } from '../lib/db'
import { checkLabel } from '../lib/scan'
import { DEMO } from '../lib/demo/mode'

// 보안 질의 — 지식 베이스 전체(우리 설계 + 국내 인증기준 + 공개 보안 문서)와
// 지금 계정의 미해결 점검 결과에 자유롭게 묻고 근거와 함께 답을 받는다. 답은 rag-ask 함수가 만든다.
//
// 판정이 아니라 '설명'이다. 신청 판정은 규칙 엔진이 하고, 여기서는 물으면 답할 뿐이다.

// 처음 온 사람이 뭘 물어야 할지 알 수 있게. 실제로 답이 잘 나오는 것들로.
const SAMPLES = [
  '지금 점검 결과에서 가장 급한 건 뭐예요?',
  '개인정보 DB는 어떻게 접근하나요?',
  'prod가 밖으로 나가는 IP가 뭐예요?',
  'dev 환경은 인터넷에서 접속되나요?',
  '개인정보 접속기록은 몇 년 보관하나요?',
  'AWS랑 GCP는 어떻게 연결돼요?',
]

// 출처 배지 색 — 우리 것(설계·정책)과 참고(공개 기준)를 눈으로 가른다.
const SOURCE_META = {
  scan:          { label: '점검 결과', cls: 'ours' },
  virtual_infra: { label: '우리 설계', cls: 'ours' },
  policy:        { label: '우리 정책', cls: 'ours' },
  rule_engine:   { label: '판정 사례', cls: 'ours' },
  ismsp:         { label: 'ISMS-P', cls: 'ref' },
  aws_baseline:  { label: 'AWS 기준', cls: 'ref' },
  gcp_baseline:  { label: 'GCP 기준', cls: 'ref' },
  mitre:         { label: 'MITRE', cls: 'ref' },
  owasp:         { label: 'OWASP', cls: 'ref' },
  mitigation:    { label: '완화책', cls: 'ref' },
  kev:           { label: 'KEV', cls: 'ref' },
  concept:       { label: '개념', cls: 'ref' },
}
const srcMeta = (s) => SOURCE_META[s] || { label: s, cls: 'ref' }

// 답한 모델. 서버가 ultra → glm → bolt 순서로 넘어가므로(_shared/chat.ts) 어느 것이 썼는지 보여 준다.
// 표에 없는 모델은 ID에서 회사 이름만 떼고 그대로.
const MODEL_NAME = {
  'nvidia/nemotron-3-ultra-550b-a55b': 'Nemotron 3 Ultra',
  'z-ai/glm-5.3-flash': 'GLM 5.3 Flash',
  'nvidia/nemotron-3.5-bolt-e4b': 'Nemotron 3.5 Bolt',
}
const modelName = (m) => MODEL_NAME[m] || String(m || '').split('/').pop()
const secs = (ms) => `${Math.max(1, Math.round(ms / 1000))}초`

// "답변 GLM 5.3 Flash · 13초 · Nemotron 3 Ultra 응답 없어 넘어감"
// 앞 모델에서 넘어왔으면 그것도 적는다 — 답이 짧거나 늦은 이유가 거기 있다.
function ModelLine({ model, tried }) {
  const ok = tried.find((x) => x.model === model && !x.error)
  const skipped = tried.filter((x) => x.error).map((x) => modelName(x.model))
  return (
    <div className="ask-model">
      답변 <b>{modelName(model)}</b>
      {ok && ` · ${secs(ok.ms)}`}
      {skipped.length > 0 && ` · ${skipped.join(', ')} 응답 없어 넘어감`}
    </div>
  )
}

export default function SecurityAsk() {
  const [turns, setTurns] = useState([])   // { q, answer, sources, error, loading }
  const [input, setInput] = useState('')
  const [busy, setBusy] = useState(false)
  // 체험 모드는 AI를 부르지 않고 미리 만든 답만 있어서, 예시 질문도 그 목록으로 바꾼다
  const [samples, setSamples] = useState(DEMO ? [] : SAMPLES)
  const endRef = useRef(null)

  useEffect(() => { endRef.current?.scrollIntoView({ behavior: 'smooth' }) }, [turns])
  useEffect(() => {
    // __DEMO__를 바로 쓴다 — 그래야 진짜 콘솔 빌드에서 이 import째 빠진다(demo/mode.js)
    if (__DEMO__) import('../lib/demo/functions').then((m) => setSamples(m.DEMO_QUESTIONS))
  }, [])

  const ask = async (q) => {
    const question = (q ?? input).trim()
    if (!question || busy) return
    setInput('')
    setBusy(true)
    const idx = turns.length
    setTurns((prev) => [...prev, { q: question, loading: true }])

    const data = await callFunction('rag-ask', { question })
    setTurns((prev) => prev.map((t, i) => i !== idx ? t : (
      data.ok
        ? { q: question, answer: data.answer, sources: data.sources || [], model: data.model, tried: data.tried || [] }
        : { q: question, error: data.error || '답변을 가져오지 못했습니다' }
    )))
    setBusy(false)
  }

  return (
    <div className="ask-page">
      <div className="ask-head">
        <h2 className="ac-title">보안 질의</h2>
        <p className="ac-sub">
          우리 클라우드 설계와 정책, 지금 계정의 점검 결과, 국내 인증기준(ISMS-P)·공개 보안 문서에 근거해 답합니다.
          자유롭게 물어보세요.
        </p>
      </div>

      <div className="ask-thread">
        {turns.length === 0 && (
          <div className="ask-empty">
            <div className="ask-empty-t">이런 걸 물어볼 수 있어요</div>
            <div className="ask-samples">
              {samples.map((s) => (
                <button key={s} className="ask-sample" onClick={() => ask(s)}>{s}</button>
              ))}
            </div>
          </div>
        )}

        {turns.map((t, i) => (
          <div key={i} className="ask-turn">
            <div className="ask-q"><span className="ask-q-ic">나</span><span>{t.q}</span></div>

            {t.loading && <div className="ask-a ask-loading">근거를 찾아 답을 만드는 중…</div>}

            {t.error && <div className="ask-a ask-err">{t.error}</div>}

            {t.answer && (
              <div className="ask-a">
                <div className="ask-a-body">{t.answer}</div>
                {t.sources?.length > 0 && (
                  <div className="ask-sources">
                    <span className="ask-sources-h">근거</span>
                    {t.sources.map((s, j) => {
                      const m = srcMeta(s.source)
                      return (
                        <span key={j} className={`ask-src ${m.cls}`} title={s.title || ''}>
                          <b>{m.label}</b> {s.source === 'scan' ? checkLabel(s.ref) : s.ref}
                        </span>
                      )
                    })}
                  </div>
                )}
                {t.model && <ModelLine model={t.model} tried={t.tried} />}
              </div>
            )}
          </div>
        ))}
        <div ref={endRef} />
      </div>

      {/* 체험 모드는 직접 묻지 못하니, 첫 답 뒤에도 남은 질문을 계속 고를 수 있게 둔다 */}
      {DEMO && turns.length > 0 && (
        <div className="ask-samples ask-samples-more">
          {samples.filter((s) => !turns.some((t) => t.q === s)).map((s) => (
            <button key={s} className="ask-sample" onClick={() => ask(s)} disabled={busy}>{s}</button>
          ))}
        </div>
      )}

      <form className="ask-bar" onSubmit={(e) => { e.preventDefault(); ask() }}>
        <input
          className="ask-input"
          placeholder={DEMO ? '체험 모드에서는 위의 준비된 질문만 답합니다' : '보안·인프라에 대해 물어보세요'}
          value={input}
          onChange={(e) => setInput(e.target.value)}
          disabled={busy || DEMO}
        />
        <button className="ac-btn" type="submit" disabled={busy || !input.trim()}>
          {busy ? '…' : '질문'}
        </button>
      </form>
    </div>
  )
}
