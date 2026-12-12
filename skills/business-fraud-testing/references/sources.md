# 조사 출처와 사용 경계

> 이 문서는 `business-fraud-testing` 조사 시 참고한 공개 자료, 라이선스/사용 방식 및 참고할 점을 기록한다.
> 원칙: **독자 작성한 중국어 요약 + 링크만 작성**; 본문, 코드, 이미지, 데이터셋을 복사하지 않는다; 라이선스가 불명확할 때는 링크와 아이디어만 다룬다.

## 1. 프레임워크/분류

| 출처 | 주소 | 라이선스/약관 | 사용 방식 |
|---|---|---|---|
| MITRE CTID Fraud Matrix | https://ctid.mitre.org/fraud | MITRE 이용 약관(저작자 표시 필요) | 단계/기술 분류 프레임워크, 요약 직접 작성; 매트릭스 내용 복제 금지 |
| MITRE ATT&CK | https://attack.mitre.org/ | MITRE 이용 약관 | 계정/진입점/회피 관련 전술 번호 매핑, 요약 직접 작성 |
| OWASP WSTG(비즈니스 로직 테스트) | https://owasp.org/www-project-web-security-testing-guide/ | CC BY-SA 4.0 | **요약 직접 작성 + 링크**, 전체 단락 이식 금지(SA 오염 방지) |
| PortSwigger Web Security Academy(로직 취약점) | https://portswigger.net/web-security/logic-flaws | 저작권 콘텐츠 | **링크만**, 본문/실습 내용 복제 금지 |

## 2. 리스크 관리/사기 방지 지식 베이스

| 출처 | 주소 | 라이선스/약관 | 사용 방식 |
|---|---|---|---|
| FraudFlow(RiskFlow Labs) | https://github.com/riskflow-labs/FraudFLow | Apache-2.0 | “업종—시나리오—경로—단계—수법—신호—통제점” 구조를 참고; 해당 데이터 파일 복제 금지; 각색한 부분은 출처 표기 |
| risk-hub | https://github.com/zhengpeitao/risk-hub | 라이선스 미표기 | **링크/아이디어만**; README/글 본문 복제 금지 |
| awesome-risk-control | https://github.com/yangliang1415/awesome-risk-control | 라이선스 미표기 | **링크/아이디어만**; 규칙 엔진/피처 센터 등 개념은 요약 직접 작성 |
| AI4Risk/awesome-fraud-detection | https://github.com/AI4Risk/awesome-fraud-detection | Apache-2.0(저장소 LICENSE 기준) | 논문/데이터셋 색인, 링크만; 데이터셋 다운로드/재배포 금지 |
| safe-graph/graph-fraud-detection-papers | https://github.com/safe-graph/graph-fraud-detection-papers | 저장소 LICENSE 참조 | 그래프 방법/데이터셋 색인, 링크만 |
| FeeiCN/security-engineering | https://github.com/FeeiCN/security-engineering | 라이선스 미표기 | 논리 결함/비즈니스 남용 분류 아이디어, 링크만; 장 복제 금지 |
| MISP | https://github.com/MISP/MISP | AGPL-3.0 | 위협 인텔리전스 플랫폼/정보 공유 개념 참고용으로만, 코드 통합 안 함 |
| StalkPhish | https://github.com/t3l3machus/StalkPhish | 저장소 LICENSE 참조 | 피싱 키트 인텔리전스 아이디어, 링크만; 코드/샘플 복제 금지 |

## 3. 업계 보고서/공개 연구

| 출처 | 주소 | 사용 방식 |
|---|---|---|
| ThreatHunter: 인터넷 블랙·그레이 산업 연구/연간 보고서 | https://www.threathunter.cn/research/topics/black-grey-industry | 공개 보고서; 사실/추세를 인용하고 출처 표기, 전체 단락 복제 금지 |
| 중국 금융 블랙·그레이 산업 거버넌스 연구 보고서(2025) | 공개 PDF(언론/연구기관 재게시) | 분류/추세 인용, 보고서명 표기; 도표/긴 단락 복제 금지 |
| 민생은행: 블랙·그레이 산업 사기 분석 및 사기 리스크 대응 모델 체계 연구 | https://www.secrss.com/articles/57362 | “논리 우회/변조/위장/요소 탈취/자동 조작/인증 위조/현금화·세탁” 분류 아이디어 인용, 요약 직접 작성 |
| 경제관찰망/텐센트 보안 등 공개 보도 | 미디어 링크 | 배경으로만 사용, 사실 단정으로 사용 금지; 비율/규모 데이터는 출처와 연도 표기 |

## 4. 참고할 만한 점(오리지널 콘텐츠로 전환 완료)

- **7단계 체인**: 정보/사전 조사 → 리소스 → 신원/계정 → 진입점 → 회피 → 남용 → 수익화;
- **리소스 상품화**: 휴대폰 번호/문자 인증 코드 수신, 기기/클라우드폰, 프록시/주거용 IP, 계정 팜, 데이터 소재, 결제 채널;
- **머신 vs 사람 기반 크라우드소싱**: 단일 계정 특징 vs 연관 그래프;
- **시나리오 매트릭스**: 가입/초대, 마케팅 혜택, 거래 환불, 콘텐츠 평가, KYC, 조직형 수익화;
- **통제 포인트**: 자격 고유성, 서버 측 재계산, 멱등성, 빈도 제어, 그래프 연관성, 수동 검토, 비용 관점;
- **AI 트렌드**: 합성 소재, AI 구매 인증/환불 증거, Agent 자동화; 탐지/검증만 작성하고 제작 방법은 작성하지 않음.

## 5. 명확히 하지 않는 사항

- 제3자 README/글/보고서 본문, 도표, 데이터셋, 코드를 복사하지 않습니다;
- 문자인증/프록시/계정/자료/캡차해독 플랫폼의 명칭, 주소, 연락처, 구매 절차를 제공하지 않습니다;
- 실제 신분증/얼굴/거래내역/계약서 제작 방법을 제공하지 않습니다;
- 자금 조작, 자금 세탁, 결제 대행, 지불 거절의 구체적인 절차를 제공하지 않습니다;
- 백신 회피/EDR 우회, C2 재개발, 주거용 IP 풀 운영을 제공하지 않습니다.

출처 라이선스가 위 내용과 일치하지 않음을 발견하면: 먼저 관련 콘텐츠 사용을 중지하고
`docs/정보및콘텐츠소스라이선스목록.md`를 업데이트한 뒤, 유지할지 결정한다.
