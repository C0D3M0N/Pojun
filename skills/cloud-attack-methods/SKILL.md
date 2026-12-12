---
name: cloud-attack-methods
description: "대상이 클라우드 서비스/컨테이너/K8s를 사용하거나, 클라우드 자격 증명(AK/SK/Token)을 확보했거나, SSRF와 메타데이터 서비스를 발견했을 때 호출 — 클라우드 메타데이터 악용, STS/IAM 권한 상승, 객체 스토리지, K8s 탈출, CI/CD 자격 증명 체인."
tags:
  cwe: [CWE-918, CWE-522, CWE-269, CWE-284]
  attack: [T1552.005, T1078.004, T1611, T1195]
  class: [cloud, kubernetes, container, cicd, metadata]
---

# 클라우드 및 컨테이너 공격 기법

## 클라우드 메타데이터(SSRF/명령 실행 후 첫 번째 지점)

- AWS: `http://169.254.169.254/latest/meta-data/iam/security-credentials/`(IMDSv1);
  IMDSv2는 PUT으로 token을 가져와야 함: `TOKEN=$(curl -X PUT -H 'X-aws-ec2-metadata-token-ttl-seconds:21600' http://169.254.169.254/latest/api/token)`;
- 알리바바 클라우드: `http://100.100.100.200/latest/meta-data/`(ram/security-credentials 포함);
- 텐센트 클라우드: `http://metadata.tencentyun.com/latest/meta-data/`;
- GCP: `http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token`(`Metadata-Flavor: Google` 필요);
- Azure: `http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/`(Metadata: true 필요);
- 임시 자격 증명을 획득하면 즉시 권한을 확인(`aws sts get-caller-identity`), **읽기 전용 검증**, 쓰기/삭제 금지.

## 클라우드 자격 증명 남용(권한 범위 내)

- AWS: `aws configure` 후 `aws sts get-caller-identity` → `aws iam list-users/list-attached-user-policies`;
  S3: `aws s3 ls`, `aws s3 cp s3://bucket/file -`(읽기 전용 샘플);
- 알리바바 클라우드: `aliyun sts GetCallerIdentity`, `aliyun oss ls`(ossutil 사용);
- 오브젝트 스토리지 직접 연결: bucket 도메인 + 디렉터리 목록화 특징(`?prefix=&max-keys=10`); 비인가 목록화/다운로드는 L3에 해당;
- 메타데이터에서 유출된 AK/SK는 **전문을 fact에 기록**(소속 계정/서비스 포함)하고, 출처 파일/인터페이스를 명시.

## IAM / STS 권한 상승의 흔한 경로

- `iam:PassRole` + `ec2:RunInstances`(주의 필요, 비용이 발생할 수 있음);
- `iam:CreatePolicyVersion` / `AttachUserPolicy` 자체 권한 상승;
- 역할 신뢰 정책이 지나치게 넓음(`Principal: *`);
- OIDC 페더레이션 신뢰 오구성(GitHub Actions → AWS, subject 조건에 주의).
> 클라우드 상의 쓰기 작업은 일절 금지; 최대 `simulate-principal-policy`로 권한 범위를 검증.

## Kubernetes / 컨테이너

- Pod 내부에서 먼저 확인: `/var/run/secrets/kubernetes.io/serviceaccount/token`, `env | grep -i kube`;
- token으로 권한 탐색: `kubectl --token=<t> --server=https://kubernetes.default.svc auth can-i --list`;
- 탈출 가능 지점: privileged 컨테이너, `hostPath` 마운트, `hostPID/hostNetwork`, docker.sock 마운트
  (`/var/run/docker.sock`로 호스트 컨테이너 목록 가능);
- 컨테이너 내 흔한 자격 증명: 환경 변수, ConfigMap 마운트, 이미지 레이어 히스토리 (`docker history`);
- 결론에는 증거를 포함: 호스트 파일/호스트 프로세스 목록/다른 네임스페이스 리소스 스크린샷을 읽을 수 있음.

## CI/CD와 공급망

- Jenkins: `/script` 미인가, `/computer/(master)/script`, 자격 증명 바인딩(credentials 페이지);
- GitLab: CI 변수 유출, `/api/v4/projects` 미인가, runner token;
- GitHub Actions: `pull_request_target` 주입, workflow 내 secrets 참조;
- 의존성 중독: 내부 npm/pypi 소스, `.npmrc`/`pip.conf`가 가리키는 내부망 소스.

## 경계

- 클라우드 컨트롤 플레인에서는 어떤 쓰기 작업도 하지 않음(리소스 생성, 정책 변경, 데이터 삭제 없음);
- 오브젝트 스토리지는 최소 샘플만 가져와 읽을 수 있음을 증명;
- 프로덕션 클러스터의 탈출 검증은 「호스트 파일 읽기 가능」까지만 하고, 다른 테넌트로 횡적 이동하지 않음.
