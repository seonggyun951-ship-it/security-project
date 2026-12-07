import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import { renameText } from './src/lib/demo/rename.js'

// 체험 사이트(--mode demo)는 진짜 콘솔과 다른 주소에 따로 올라간다 — https://test-plan-action.github.io/
// (GitHub 조직 test-plan-action의 저장소 test-plan-action.github.io). 진짜 콘솔 주소를 짐작할 길을 남기지 않으려고
// 개인 계정 아래(/security-project/demo/)가 아니라 별도 조직의 루트에 둔다. 빌드는 dist-demo로(package.json).
//
// __DEMO__는 true/false 글자 그대로 박는다. 식(env === '1')으로 두면 빌드 도구가 다른 파일까지
// 값을 따라가지 못해 안 쓰는 쪽(진짜 콘솔의 예시 데이터, 체험의 진짜 DB 연결)이 빌드에 남는다.
// 체험 빌드에선 실제 AWS 구성이 드러나는 두 파일을 가짜 회사 구성으로 바꾼다(demo/rename.js 대응표).
//   design-facts.js — 계정 번호(문서용 예시 번호로), VPC 이름·대역
//   rules.js        — 화면에 나오는 VPC 이름('운영 (vpc-prod)' 등)
// 예시 데이터·AI 답도 같은 표로 바꿔 두었으므로 규칙 엔진 판정이 그대로 맞는다.
// 계정 번호는 여기에 실제 값을 적지 않고 칸을 찾아 바꾼다.
const DEMO_FILES = ['/src/lib/design-facts.js', '/src/lib/rules.js']
const demoRename = {
  name: 'demo-rename',
  transform(code, id) {
    const p = id.replace(/\\/g, '/')
    if (!DEMO_FILES.some((f) => p.endsWith(f))) return
    return renameText(code.replace(/("account":\s*")\d{12}"/, '$1111122223333"'))
  },
  // 탭 제목이 저장소 이름(security-project)이라 진짜 콘솔 주소의 실마리가 된다 — 화면의 앱 이름으로
  transformIndexHtml: (html) => html.replace(/<title>[^<]*<\/title>/, '<title>Security Dashboard</title>'),
}

export default defineConfig(({ mode }) => {
  const demo = mode === 'demo'
  return {
    plugins: demo ? [react(), demoRename] : [react()],
    define: { __DEMO__: JSON.stringify(demo) },
    base: demo ? '/' : '/security-project/',
    ...(demo && { build: { outDir: 'dist-demo' } }),
  }
})
