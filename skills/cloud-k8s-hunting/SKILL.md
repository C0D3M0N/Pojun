---
name: cloud-k8s-hunting
description: "K8s/컨테이너 측 빠른 진입점: 6443/10250/2375/2379를 발견하거나 컨테이너 셸을 확보한 경우, 이 페이지에 따라 컨트롤 플레인/노드 측을 열거하세요; 클라우드 메타데이터, 자격 증명, 탈출 전체 체인은 cloud-attack-methods를 참조하세요."
tags:
  cwe: [CWE-918, CWE-306, CWE-269]
  attack: [T1552.005, T1611, T1613]
  class: [cloud, kubernetes, container, metadata]
---

# K8s / 컨테이너 영역 진입점

먼저 `cloud-attack-methods`를 로드합니다: 메타데이터, STS/IAM, 객체 스토리지, 컨테이너 탈출, CI/CD가 모두 거기에 있습니다.
이 페이지에서는 제어 평면/노드 평면의 열거 순서와 판별 기준만 보완합니다.

## 열거 순서

1. **API Server**: `:6443/version`, `/api/v1/namespaces`, `/apis`;
   토큰이 있을 때 `kubectl --token=<t> --server=https://<host>:6443 auth can-i --list`.
2. **Kubelet**: `:10250/pods`, `:10250/runningpods/`, `:10250/metrics`;
   익명으로 pod를 나열할 수 있으면 노드 평면이 열린 것입니다.
3. **etcd**: `:2379/v2/keys`, `:2379/health`; `etcdctl --endpoints=<host>:2379 endpoint health`.
4. **Docker API**: `:2375/version`, `:2375/containers/json`; `docker -H tcp://<host>:2375 ps`.
5. **컨테이너 내부**: `/var/run/secrets/kubernetes.io/serviceaccount/token`, `env | grep -i kube`;
   `capsh --print`, `mount`, `/proc/1/root`, `/var/run/docker.sock`.

## 통과 기준

- namespace/pod/secret/configmap을 나열할 수 있거나 SA 토큰에 해당하는 API 권한을 읽을 수 있음;
- Kubelet 익명 `/pods`가 실제 pod 목록을 반환함(401/403이 아님);
- etcd에서 keys를 읽을 수 있음; Docker API에서 컨테이너/이미지를 나열할 수 있음; 컨테이너 내부에서 호스트 파일 또는 호스트 프로세스를 읽을 수 있음;
- 단순히 포트가 열려 있거나/인증서 오류가 있거나/일괄 403인 경우는 평면이 열린 것으로 간주하지 않습니다.

## 흔한 오탐 지점

- 6443은 401을 반환하지만 SA token을 바꾸면 권한이 있음; 먼저 token을 열거한 뒤 죽은 것으로 판단.
- 10250은 클라이언트 인증서가 필요함; `/pods` 403이 `/metrics`도 닫혔다는 뜻은 아님.
- 2375는 TLS 버전(2376)만 열려 있거나 네트워크 정책에 막혀 있음; 먼저 핸드셰이크를 확인.
- 클라우드 메타데이터 401/403은 대부분 IMDSv2/강화 때문이므로 PUT token으로 바꿔 다시 시도.