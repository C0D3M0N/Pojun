# 12 · 출처 색인

## 공식 문서

- 보안 가이드: https://developers.weixin.qq.com/miniprogram/dev/framework/security.html
- 일반 위험: https://developers.weixin.qq.com/miniprogram/security/basic/risk.html
- 로그인: https://developers.weixin.qq.com/miniprogram/dev/framework/open-ability/login.html
- code2Session: https://developers.weixin.qq.com/miniprogram/dev/api-backend/open-api/login/auth.code2Session.html
- 휴대폰 번호: https://developers.weixin.qq.com/miniprogram/dev/framework/open-ability/getPhoneNumber.html
- DB 규칙: https://developers.weixin.qq.com/miniprogram/dev/wxcloud/guide/database/security-rules.html
- 클라우드 함수 규칙: https://developers.weixin.qq.com/miniprogram/dev/wxcloud/guide/functions/security-rules.html
- 스토리지 규칙: https://developers.weixin.qq.com/miniprogram/dev/wxcloud/guide/storage/security-rules.html
- 비즈니스 도메인: https://developers.weixin.qq.com/miniprogram/dev/framework/ability/domain.html
- 플러그인: https://developers.weixin.qq.com/miniprogram/dev/framework/plugin
- Worker: https://developers.weixin.qq.com/miniprogram/dev/framework/workers.html
- WXWebAssembly: https://developers.weixin.qq.com/miniprogram/dev/framework/performance/wasm.html
- Skyline: https://developers.weixin.qq.com/miniprogram/dev/framework/runtime/skyline/introduction.html
- 코드 난독화: https://developers.weixin.qq.com/miniprogram/dev/devtools/code_obfuscation.html
- Source Map: https://developers.weixin.qq.com/miniprogram/dev/devtools/sourcemap.html
- 자동화: https://developers.weixin.qq.com/miniprogram/dev/devtools/auto/
- 인터페이스 취약점 스캔: https://developers.weixin.qq.com/miniprogram/dev/devtools/vulnerability.html
- 결제 서명 검증: https://pay.weixin.qq.com/doc/v3/merchant/4012365342
- 결제 모범 사례: https://pay.weixin.qq.com/doc/v3/merchant/4012073699
- 결제 공개키 검증: https://pay.weixin.qq.com/doc/v3/merchant/4013053249

## 방법론/사례

- 위챗 미니프로그램 침투 테스트 가이드: https://sanshiok.com/archive/14.html
- 위챗 미니프로그램 침투: https://c1oudfl0w0.github.io/blog/2025/07/23/微信小程序渗透/
- App 및 미니프로그램 침투: 패킷 캡처, 인증서 피닝 우회 및 디컴파일: https://xycovo.com/posts/app-miniprogram-pentest-primer/
- 한 번의 위챗 미니프로그램 침투 실전 기록: https://forum.butian.net/share/1227
- SRC 사례｜한 기업 미니프로그램의 네 가지 취약점 발굴 과정: https://cloud.tencent.com/developer/article/2391325
- sign 암호화 미니프로그램 취약점 발굴: https://www.anquanke.com/post/id/299052
- 위챗 미니프로그램 클라우드 개발 데이터베이스 침투: https://dawnnnnnn.com/2023/06/:/day/微信小程序云开发数据库渗透/index.html
- 위챗 미니프로그램 침투의 다섯 갈래: https://www.cnblogs.com/dxp5201/articles/17814600.html
- 위챗 미니프로그램 자동화 감사: 언패킹부터 Agent 지능형 분석까지: https://www.bx33661.com/blog/wechat-miniapp-security-audit
- 위챗 미니프로그램 보안 요구사항 베이스라인: https://www.secrss.com/articles/34011
- 감독 기관이 미니프로그램의 암호화 누락을 어떻게 발견하는가: https://www.secrss.com/articles/82117
- KeyMagnet 자격 증명 유출 연구: https://www.secrss.com/articles/79472
- MiniCAT 페이지 간 요청 위조: https://www.secrss.com/articles/78855

## 도구

- KillWxapkg: https://github.com/Ackites/KillWxapkg
- wedecode: https://github.com/biggerstar/wedecode
- unveilr 미러: https://github.com/AnkioTomas/unveilr
- wxapkg-dump: https://github.com/RYF5584/wxapkg-dump
- seeWxapkg: https://github.com/Leslie-SSS/seeWxapkg
- Gwxapkg: https://github.com/25smoking/Gwxapkg
- wx-mp-mcp: https://github.com/WhiteNightShadow/wx-mp-mcp
- WMPFDebugger: https://github.com/evi0s/WMPFDebugger
- miniprogram-automator: https://www.npmjs.com/package/miniprogram-automator
- wechat-devtools-mcp: https://github.com/WaterTian/wechat-devtools-mcp
- miniapp-audit-skills: https://github.com/bx33661/miniapp-audit-skills
- wxmini-security-audit: https://github.com/sssmmmwww/wxmini-security-audit
- gitleaks: https://github.com/gitleaks/gitleaks
- semgrep: https://github.com/semgrep/semgrep
- ast-grep: https://github.com/ast-grep/ast-grep
- webcrack: https://github.com/j4k0xb/webcrack
- synchrony: https://github.com/relative/synchrony
- decode-js: https://github.com/xzgc/jsjiami
- wabt: https://github.com/WebAssembly/wabt
- mitmproxy: https://github.com/mitmproxy/mitmproxy
- r0capture: https://github.com/r0ysue/r0capture

## 표준

- OWASP MASTG: https://mas.owasp.org/MASTG/
- OWASP API Top 10: https://owasp.org/API-Security/editions/2023/en/0x11-t10/
- 넷이즈 SRC 업계 보안 테스트 규범: https://aq.163.com/noticeDetail/?id=247
- 텐센트 TSRC: https://security.tencent.com/index.php/blog/msg/330
- 360SRC 규칙: https://security.360.cn/Reward/rules
- BILISRC 규칙: https://security.bilibili.com/announcement/28
- 리핑 SRC: https://security.liepin.com/announcement/msg/153
