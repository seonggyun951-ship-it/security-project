// 체험 모드 — 이력서 링크로 들어온 사람이 로그인 없이 예시 데이터로 모든 화면을 둘러본다.
//
// 진짜 콘솔과는 아예 다른 빌드·다른 주소다: `vite build --mode demo` → dist-demo → https://test-plan-action.github.io/
// (npm run deploy:demo).
// 켜고 끄는 스위치가 아니라 빌드할 때 정해지는 상수(vite.config.js의 __DEMO__)라서, 진짜 콘솔 빌드에는
// 예시 데이터가, 체험 빌드에는 진짜 Supabase 연결 코드와 키가 들어가지 않는다(안 쓰는 쪽은 빌드에서 빠진다).
// 단, 체험 파일을 불러오는 자리(supabase.js, db.js·SecurityAsk의 import())는 DEMO 대신 __DEMO__를 바로 쓴다.
// 빌드 도구가 파일을 나누는 게 DEMO 값을 옮겨 넣는 것보다 먼저라, DEMO로 쓰면 예시 데이터가 진짜 콘솔에 남는다.
/* global __DEMO__ */
// 체험판엔 로그인하기·로그아웃이 없다 — 진짜 콘솔 주소로 이어지는 길을 남기지 않는다.
export const DEMO = __DEMO__
