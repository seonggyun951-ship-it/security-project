// 답변 모델을 순서대로 불러 본다 (rag-ask · rag-explain 공용).
//
// 무료 NIM은 같은 모델도 시간대에 따라 몇 초에서 아예 무응답까지 오락가락한다.
// 2026-11-16에 nemotron-3-ultra가 9~16초로 6번 연속 답하다가 한 시간 뒤 무응답이 됐고,
// 그 전엔 gpt-oss-20b가 4초 → 40~143초가 됐다. 한 모델에 걸면 그 모델이 죽는 순간
// 기능이 통째로 멈추므로, 답이 없으면 다음 모델로 넘어간다.
//
// 넘어가는 기준은 '다 쓰는 데 걸린 시간'이 아니라 '쓰기 시작했는가'다. 스트리밍으로 받아
//   - 첫 글자(생각 단계 포함)가 firstMs 안에 안 오면 → 대기열에 걸렸거나 죽은 것, 다음으로
//   - 쓰기 시작했으면 끝까지 기다린다. 다만 stallMs 넘게 한 글자도 안 오면 멈춘 것으로 본다
// 총 시간으로 끊으면 거의 다 쓴 답을 버리고 처음부터 다시 쓰게 된다.
//
// 단, 함수 제한(150초)은 넘을 수 없다. 넘으면 마지막 모델까지 가 보지도 못하고 함수째
// 끊기므로 전체 기한(BUDGET_MS)을 두고, 마지막 모델이 쓸 시간(RESERVE_MS)은 늘 남긴다.
// 첫 글자까지 잰 값(2026-11-16 01:18, rag-search probe_chat.stream):
//   bolt 0.4초 · glm 10초 · gpt-oss 49초 · ultra 74초 — 느린 건 대부분 대기열이었다.
//   ultra는 멀쩡할 때 9~16초에 다 썼으니 15초 안에 첫 글자가 없으면 밀린 것으로 본다.
export const CHAT_CHAIN = [
  { model: 'nvidia/nemotron-3-ultra-550b-a55b', firstMs: 15_000 },  // 살아 있으면 9~16초, 가장 정확
  { model: 'z-ai/glm-5.3-flash',                firstMs: 30_000 },  // 첫 글자 10초, 다 쓰기 19~57초. 점검 결과 답이 가장 좋았다
  { model: 'nvidia/nemotron-3.5-bolt-e4b',      firstMs: 15_000 },  // 1~2초, 짧고 얕지만 마지막 보험
]
const STALL_MS = 20_000
const BUDGET_MS = 140_000   // 요청이 들어온 때부터. 함수 제한 150초에서 응답 보낼 몫을 뺐다
const RESERVE_MS = 12_000   // 마지막 모델 몫

const NIM_CHAT = 'https://integrate.api.nvidia.com/v1/chat/completions'

// NIM 스트림(SSE)을 읽는다. 조각마다 onDelta를 부르고, 끝나면 모은 결과를 돌려준다.
// 추론형은 생각을 reasoning_content(모델에 따라 reasoning)로, 본문을 content로 보낸다.
export async function readStream(res: Response, onDelta: (d: { content: string; reasoning: string }) => void) {
  const reader = res.body!.getReader()
  const dec = new TextDecoder()
  let buf = '', content = '', reasoning = ''
  let finish: string | null = null, usage: unknown = null
  for (;;) {
    const { value, done } = await reader.read()
    if (done) break
    buf += dec.decode(value, { stream: true })
    let nl
    while ((nl = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, nl).trim()
      buf = buf.slice(nl + 1)
      if (!line.startsWith('data:')) continue
      const data = line.slice(5).trim()
      if (data === '[DONE]') continue
      let j
      try { j = JSON.parse(data) } catch { continue }
      if (j.usage) usage = j.usage
      const ch = j.choices?.[0]
      if (!ch) continue
      if (ch.finish_reason) finish = ch.finish_reason
      const d = { content: ch.delta?.content || '', reasoning: ch.delta?.reasoning_content || ch.delta?.reasoning || '' }
      content += d.content
      reasoning += d.reasoning
      onDelta(d)
    }
  }
  return { content, reasoning, finish, usage }
}

// 스트리밍 요청 본문. 쓴 토큰 수(usage)는 스트림 끝에 따로 받는다 — explanations에 남긴다.
export const streamBody = (model: string, messages: unknown, max_tokens: number, temperature: number) =>
  JSON.stringify({ model, messages, temperature, max_tokens, stream: true, stream_options: { include_usage: true } })

// clean: 모델 본문을 다듬는 함수. 다듬고 나서 비면 실패로 보고 다음 모델로 간다.
// model: 호출하는 쪽이 모델을 콕 집으면 그 하나만 기다린다(시험용).
// startedAt: 요청이 들어온 시각. 검색에 쓴 시간도 함수 제한에 들어가므로 여기서부터 잰다.
// chain: 순서를 바꿔 시험할 때만(rag-search probe_chain). 평소엔 CHAT_CHAIN.
export async function chatWithFallback(key: string, {
  messages, max_tokens, temperature, model = null, clean = (s: string) => s.trim(), startedAt = Date.now(), chain: given = null,
}: {
  messages: Array<{ role: string; content: string }>
  max_tokens: number
  temperature: number
  model?: string | null
  clean?: (s: string) => string
  startedAt?: number
  chain?: Array<{ model: string; firstMs: number }> | null
}) {
  const chain = given || (model ? [{ model, firstMs: 60_000 }] : CHAT_CHAIN)
  const end = startedAt + BUDGET_MS
  const tried: Array<{ model: string; ms: number; first_ms?: number; error?: string }> = []
  for (let i = 0; i < chain.length; i++) {
    const { model: m, firstMs } = chain[i]
    const last = i === chain.length - 1
    const deadline = last ? end : end - RESERVE_MS
    const t0 = Date.now()
    if (deadline - t0 < 1000) { tried.push({ model: m, ms: 0, error: '남은 시간 없음' }); continue }

    // 타이머 하나를 상황에 맞게 다시 건다: 첫 글자 기다림 → (글자가 올 때마다) 멈춤 감시.
    // 어느 경우든 기한(deadline)을 넘기지 않는다.
    const ctrl = new AbortController()
    let why = '', timer = 0, firstAt = 0
    const arm = (ms: number, reason: string) => {
      clearTimeout(timer)
      const left = deadline - Date.now()
      why = left < ms ? '함수 시간 한도에 닿음' : reason
      timer = setTimeout(() => ctrl.abort(), Math.max(0, Math.min(ms, left)))
    }
    arm(firstMs, `${firstMs / 1000}초 동안 첫 글자 없음`)
    try {
      const res = await fetch(NIM_CHAT, {
        method: 'POST',
        headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' },
        body: streamBody(m, messages, max_tokens, temperature),
        signal: ctrl.signal,
      })
      if (!res.ok) {
        const d = await res.text().catch(() => '')
        throw new Error(`${res.status} ${d.slice(0, 120)}`)
      }
      // 역할만 담긴 빈 조각은 세지 않는다 — 대기열에 걸려 있어도 그건 바로 올 수 있다.
      const out = await readStream(res, (d) => {
        if (!d.content && !d.reasoning) return
        if (!firstAt) firstAt = Date.now()
        arm(STALL_MS, `쓰다가 ${STALL_MS / 1000}초 멈춤`)
      })
      clearTimeout(timer)
      const content = clean(out.content)
      // 생각에 토큰을 다 쓰면 본문이 비거나 중간에 잘린 채로 온다. 오류가 아니라
      // 정상 응답으로 오니 여기서 걸러야 한다 — 잘린 답을 내보내느니 다음 모델이 낫다.
      if (!content || out.finish === 'length') {
        throw new Error(`본문 ${content ? '잘림' : '비어 있음'} (finish_reason: ${out.finish}, 생각 ${out.reasoning.length}자)`)
      }
      tried.push({ model: m, ms: Date.now() - t0, first_ms: firstAt - t0 })
      return { content, usage: out.usage, model: m, tried }
    } catch (e) {
      clearTimeout(timer)
      const msg = ctrl.signal.aborted ? why : String(e instanceof Error ? e.message : e)
      console.error(`답변 모델 ${m} 실패, 다음으로:`, msg)
      tried.push({ model: m, ms: Date.now() - t0, ...(firstAt ? { first_ms: firstAt - t0 } : {}), error: msg })
    }
  }
  throw new Error('답변 모델이 모두 응답하지 않았습니다 — '
    + tried.map((t) => `${t.model.split('/')[1]}: ${t.error}`).join(' · '))
}
