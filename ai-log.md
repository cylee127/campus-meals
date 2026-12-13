# AI 활용과 검증 기록

## 내가 결정하고 직접 확인한 일

학생 주문부터 직원 수령까지를 서비스 범위로 정했다. 식당은 51장국밥, 경성카츠, 포포 420, 광뚝, 비비고고로 골랐다. 수업의 Git Bash, W3 장애 전환, W9 인증 파일 방식을 기준으로 삼았고 업무 DB와 시험 DB를 분리하도록 요청했다.

Solid Cloud 자원 한도를 늘렸다. ops 복구 경로를 확인할 때는 임시 암호를 설정하고 웹 콘솔에 직접 로그인했다. 첫 점검 뒤 임시 계정을 회수했고 재부팅 전에도 콘솔에서 확인한 결과를 공유했다. 독립 VM을 다시 만들 때는 [첫 부팅](evidence/final/repro-console-1.png)과 [두 번째 부팅](evidence/final/repro-console-2.png)의 주문, 재시도, 품절 결과를 직접 확인했다.

내가 요구사항과 계획을 제시하고 Codex가 제안한 세부 절차와 수정 사항을 검토했다. 변경 대상과 영향, 중단 조건, 복구 방법을 확인한 뒤 범위를 정해 실행을 승인했다. S1 재시험에서 요청 수가 늘어날 때와 독립 환경을 삭제할 때는 각각 별도로 검토하고 승인했다.

작업 지침은 코드 변경 전에 계획을 먼저 제시하고, 실패 시 되돌릴 수 있는 사본을 확보하며, 비밀값을 코드에 넣지 않는 것이었다. 변경 뒤에는 린트·타입·회귀 검사와 변경점 요약을 요구했다. Terraform은 형식과 구성 검사, TFLint, 모의 계획을 함께 확인했다. 업무와 시험 DB를 분리하고 동일 주문을 재시도해도 재고가 한 번만 줄어드는 것을 통과 조건으로 정했다.

## Codex에 맡긴 작업과 검증 방법

| 맡긴 일 | 확인에 사용한 자료 |
|---|---|
| 주문·인증·재고 처리, DB 복제와 백업 구현 | [동시 주문과 중복 요청](evidence/p2/results.json), [당일 주문별 잔량](evidence/final/cloud-demo-20261213/order-results.csv), [복제 대조](evidence/final/cloud-demo-20261213/replication.json) |
| Terraform 코드 작성, 승인한 배포와 독립 환경 반환, 재부팅 후 임시 권한 회수 | [정책 검사](terraform/tests/p3.tftest.hcl), [생성과 반환](evidence/final/reproduction.json), [회수 결과](evidence/ops-reboot-20261209/cleanup.json) |
| 부하·장애 시험 도구 구현과 승인 범위 내 실행, 원장 검증 | [S1 원장](evidence/final/s1-ledger.json), [S2 검산](evidence/final/recheck13.py), [독립 복원](evidence/final/dec13-recovery.json) |
| 측정 결과 해석, 보고서 초안·도식 작성 및 제출 파일 검사 | [응답별 집계](evidence/final/dec13-comparison.json), [계측 자료](evidence/p9/order-diagnostics-20261212/results.json), [보고서](docs/REPORT.md) |

## AI가 잘못 판단한 사례

| 발생한 문제 | 발견과 영향 | 수정과 재검증 |
|---|---|---|
| AI가 약 2.10초 간격인 VIP 조회를 같은 시점으로 처리했다. | 복구까지 대기해 첫 개선 회차의 복구 명령이 124.41초에 실행됐다. 120초 제한을 넘겼다. | 같은 구간에서 관측하고 오류 땐 복구를 우선하도록 고쳤다. 별도 승인한 [재시험](evidence/final/s1-ledger.json)에서 첫 성공 4.10초, 열 번째 13.07초, 복구 명령 18.05초를 확인했다. |
| 첫 100 RPS 발생기의 대기 용량이 부족했다. | 2분 예열에서 1,151건을 보내지 못해 비교 조건이 무효였다. | 대기량과 전송 스케줄을 보완했다. 미전송 0건인 정식 시험을 진행했고 두 앱의 실제 실패도 [원표](evidence/final/pressure.json)에 남겼다. |
| 새 로컬 비교 도구가 다른 모듈이 내부에서 가져온 APPS를 다시 참조했다. | strict mypy가 공개되지 않은 속성으로 판단했다. | 정의한 모듈에서 직접 가져오도록 고친 뒤 타입 검사와 [대상 시험](tests/test_local_comparison.py)을 다시 실행했다. |
| 재시작한 컨테이너 두 개가 원래 주소를 받을 것으로 예상했다. | 앱과 첫 Nginx의 주소가 뒤바뀌어 검사가 중단됐다. | 대상과 소유권을 대조하고 원래 순서로 복구했다. [세션과 주문 7건, 이벤트 11건](evidence/final/availability-checks.json)을 대조했다. |

운영 VM 7대를 전부 삭제하고 다시 만든 시험과 실제 업무 유실 시험은 하지 않았다. 최종 검토와 제출은 내가 맡는다.
