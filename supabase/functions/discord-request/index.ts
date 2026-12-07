import { serve } from "https://deno.land/std@0.168.0/http/server.ts"
import { createClient } from 'https://esm.sh/@supabase/supabase-js@2'
import { discordEnabled, requestHash, describe, buttons } from '../_shared/discord.ts'

// 아직 디스코드에 올리지 않은 신청을 찾아, 승인 · 거절 버튼과 함께 채널에 올린다. 모든 신청이 대상이다.
//
// 화면은 "올려 달라"고만 한다. 무엇을 올릴지는 여기서 DB를 보고 정한다 —
// 화면이 보낸 글을 그대로 올리면 실제 신청과 다른 내용으로 승인받을 수 있다.
//
//   { }                     아직 안 올린 것을 모두 올린다 (신청 직후 · 승인 화면을 열 때)
//   { resend: request_id }   그 신청을 다시 올린다. 앞서 받은 디스코드 승인은 지워진다 (관리자만)

const cors = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type'
}
const json = (body, status = 200) => new Response(JSON.stringify(body), {
  headers: { ...cors, 'Content-Type': 'application/json' }, status
})
const OPEN = ['pending', 'awaiting_super']

async function post(r) {
  const res = await fetch(`https://discord.com/api/v10/channels/${Deno.env.get('DISCORD_CHANNEL_ID')}/messages`, {
    method: 'POST',
    headers: { Authorization: `Bot ${Deno.env.get('DISCORD_BOT_TOKEN')}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ content: describe(r), components: buttons(r.id), allowed_mentions: { parse: [] } }),
  })
  if (!res.ok) {
    const text = (await res.text()).slice(0, 120)
    throw new Error(`디스코드 전송 실패 (${res.status}) ${await whyNot(res.status)} ${text}`.slice(0, 300))
  }
  return (await res.json()).id
}

// 못 올린 까닭을 사람이 고칠 수 있는 말로 바꾼다 — 봇이 들어가 있는 서버에서 그 채널을 찾아본다.
// (서버의 채널 목록은 봇이 그 채널을 볼 수 없어도 나온다)
async function whyNot(status) {
  if (status === 401) return '— 봇 토큰이 틀렸습니다.'
  if (status !== 403 && status !== 404) return ''
  try {
    const headers = { Authorization: `Bot ${Deno.env.get('DISCORD_BOT_TOKEN')}` }
    const channelId = Deno.env.get('DISCORD_CHANNEL_ID')
    const guilds = await (await fetch('https://discord.com/api/v10/users/@me/guilds', { headers })).json()
    if (!Array.isArray(guilds) || guilds.length === 0) return '— 봇이 들어가 있는 서버가 없습니다.'
    for (const g of guilds.slice(0, 10)) {
      const channels = await (await fetch(`https://discord.com/api/v10/guilds/${g.id}/channels`, { headers })).json()
      const c = Array.isArray(channels) && channels.find((x) => x.id === channelId)
      if (!c) continue
      if (![0, 5].includes(c.type)) return `— '${g.name}' 서버의 '${c.name}'은 글을 올리는 채널이 아닙니다(종류 ${c.type}).`
      return `— '${g.name}' 서버의 #${c.name} 채널을 봇이 볼 수 없습니다. 채널 권한에서 봇에게 채널 보기 · 메시지 보내기를 허용해 주세요.`
    }
    return `— 봇이 들어가 있는 서버(${guilds.map((g) => g.name).join(', ')})에 이 채널이 없습니다. 다른 서버의 채널 번호입니다.`
  } catch {
    return ''
  }
}

serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: cors })
  try {
    const authHeader = req.headers.get('Authorization') || ''
    const userClient = createClient(Deno.env.get('SUPABASE_URL'), Deno.env.get('SUPABASE_ANON_KEY'), {
      global: { headers: { Authorization: authHeader } }
    })
    const { data: { user }, error: authError } = await userClient.auth.getUser(authHeader.replace('Bearer ', ''))
    if (authError || !user) return json({ ok: false, error: '로그인이 필요합니다' }, 401)

    // 디스코드 앱을 아직 연결하지 않았으면 아무것도 하지 않는다
    if (!discordEnabled()) return json({ ok: true, enabled: false, sent: 0 })

    const supabase = createClient(Deno.env.get('SUPABASE_URL'), Deno.env.get('SUPABASE_SERVICE_ROLE_KEY'))
    const { resend } = await req.json().catch(() => ({}))

    if (resend) {
      const { data: adminRow } = await supabase.from('admins').select('user_id').eq('user_id', user.id).maybeSingle()
      if (!adminRow) return json({ ok: false, error: '관리자만 다시 보낼 수 있습니다' }, 403)
      // 앞서 올린 글은 버튼을 없애고 무효라고 적는다 — 버튼이 살아 있으면 어느 글을 눌러야 할지 헷갈린다.
      // 글은 기록으로 남긴다. 못 고쳐도(지워진 글 등) 다시 보내기는 계속한다.
      const { data: before } = await supabase.from('aws_requests').select('discord_message_id').eq('id', resend).in('status', OPEN).maybeSingle()
      if (before?.discord_message_id && before.discord_message_id !== 'sending') {
        await fetch(`https://discord.com/api/v10/channels/${Deno.env.get('DISCORD_CHANNEL_ID')}/messages/${before.discord_message_id}`, {
          method: 'PATCH',
          headers: { Authorization: `Bot ${Deno.env.get('DISCORD_BOT_TOKEN')}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ content: '🚫 다시 보내져 무효가 된 승인 요청입니다. 아래 새 글에서 승인해 주세요.', components: [] }),
        }).catch(() => {})
      }
      // 다시 올리면 앞서 받은 승인은 지운다 — 새 메시지의 내용으로 다시 승인받아야 한다
      const { error } = await supabase.from('aws_requests')
        .update({ discord_message_id: null, discord_hash: null, discord_approved_at: null, discord_approver_id: null, discord_approver_name: null, discord_error: null })
        .eq('id', resend).in('status', OPEN)
      if (error) throw error
    }

    let q = supabase.from('aws_requests').select('*').in('status', OPEN).is('discord_message_id', null)
      .order('requested_at', { ascending: true }).limit(50)
    if (resend) q = q.eq('id', resend)
    const { data: rows, error: listErr } = await q
    if (listErr) throw listErr

    let sent = 0
    const errors = []
    for (const r of rows || []) {
      // 두 화면이 동시에 불러도 한 번만 올라가게 먼저 자리를 잡는다
      const { data: claimed } = await supabase.from('aws_requests').update({ discord_message_id: 'sending' })
        .eq('id', r.id).is('discord_message_id', null).select().maybeSingle()
      if (!claimed) continue
      try {
        const messageId = await post(claimed)
        await supabase.from('aws_requests')
          .update({ discord_message_id: messageId, discord_hash: await requestHash(claimed), discord_error: null }).eq('id', r.id)
        sent++
      } catch (e) {
        // 못 올린 이유를 신청에 적어 둔다 — 승인 화면이 이유와 '다시 보내기'를 보여 준다
        const why = String(e.message || e).slice(0, 300)
        await supabase.from('aws_requests').update({ discord_message_id: null, discord_error: why }).eq('id', r.id)
        errors.push(why)
      }
    }
    return json({ ok: errors.length === 0, enabled: true, sent, error: errors[0] || null })
  } catch (e) {
    console.error('discord-request error:', e)
    return json({ ok: false, error: String(e) }, 500)
  }
})
