# Campus Meals · 학내 식당 사전 주문

학생이 메뉴를 고르고 주문하면 직원이 접수·조리·준비·수령을 관리하는 학내 서비스다. 성능·확장을 1순위, 가용성을 2순위로 두고 재고 정합성과 장애 시 접수 여부를 함께 측정했다. 과제 환경에는 합성 사용자와 주문만 사용했다.

[GitHub 공개 저장소](https://github.com/cylee127/campus-meals) · [보고서 Markdown](docs/REPORT.md) · [보고서 PDF](docs/REPORT.pdf) · [AI 활용](ai-log.md) · [출처와 이용 조건](THIRD_PARTY.md) · [자동 검사](https://github.com/cylee127/campus-meals/actions)

![실제 배치와 접속 경로](docs/figures/architecture.svg)

## 검증 결과

업무 주문은 [초기 점검](evidence/final/ops.json)부터 [당일 검증 전](evidence/final/cloud-demo-20261213/inventory-before.json)까지 11건이었고 [검증 뒤](evidence/final/cloud-demo-20261213/inventory-after.json) 21건이 됐다. [취소·수령 및 재고 대조](evidence/final/cloud-demo-20261213/integrity.json)는 [식당별 기록](evidence/final/cloud-demo-20261213/order-results.csv), [학생 화면](evidence/final/cloud-demo-20261213/student.png), [직원 화면](evidence/final/cloud-demo-20261213/staff.png)에서 확인할 수 있다.

| 범위 | 확인한 내용 |
|---|---|
| 학생과 직원 | [수령 화면](evidence/final/cloud-demo-20261213/pickup.png)과 [포트 교차 주문](evidence/p5/https-orders.txt). [100명 동시 주문](evidence/p2/results.json) 결과 재고 30개 중 접수 30건, 품절 70건, 잔량 0개. 동일 요청 20회는 주문 1건. |
| [S1 장애](#s1) | 기본 감시 실패 118건에서 개선 감시 실패 3건으로 감소. 내부 VIP의 첫 정상 주문 4.10초, 외부 예비 포트의 명시적 선택 5.11초. |
| [S2 성장](#s2) | 100 RPS에서 공통 10분씩 3회 비교. 두 앱 성공률 23.05% → 세 앱 100%. 주문 p95 2,211.83 → 774.17ms. |
| [13일 클라우드 재측정](evidence/final/dec13-comparison.json) | 앱 세 대에서 DB 연결을 재사용했다. 공통 10분씩 3회에서 주문 p95는 774.17 → 346.03ms, 30분 전체는 762.79 → 323.84ms였다. 30분 18만 건 모두 성공했고 700ms를 넘긴 주문은 2,287건에서 226건으로 줄었다. |
| [12월 13일 운영 확인](evidence/final/cloud-demo-20261213/summary.json) | 학생과 직원이 두 HTTPS 진입점을 교차 사용했다. 다섯 식당에서 신규 주문 10건, 취소·수령 각 5건을 확인했다. 기존 업무 주문 11건과 시험 주문 10만 건이 보존됐다. |
| [격리 복구](evidence/final/drill-f.json) | 두 진입점에서 앱 3→2→3 분산을 확인했다. 압축 해제본에서 RPO 상한 2.828초, RTO 20.465초, 복원 시 누락된 합성 주문 2건을 확인했다. |
| [운영 복귀](evidence/final/dec13-operations.json) | 10·25·50·100 RPS 각 5분과 100 RPS 10분 재확인을 통과했다. 업무는 기존 버전으로 복귀했다. [세 앱의 분산 대상 축소·재편입](evidence/final/dec13-scale.json)과 [두 DB의 격리 복원](evidence/final/dec13-recovery.json)을 확인했다. 100 RPS 초과, 실서비스 재해 RPO·RTO, 운영 VM 7대 전체의 삭제·재생성은 검증하지 않았다. |

## 로컬 시연

Windows의 Docker Desktop Linux 엔진에서 `desktop-linux` 컨텍스트와 15050 포트의 사용 여부를 확인한다. 기존에 같은 이름의 시연 프로젝트가 있으면 먼저 해당 프로젝트의 소유자와 데이터를 확인한다.

```bash
bash scripts/local.sh start
bash scripts/local.sh status
```

1. [로컬 화면](http://127.0.0.1:15050/)을 별도 브라우저 프로필 두 개로 연다. 로컬 전용 합성 역할은 학생 `student`와 직원 `staff`다. 최초 실행 때 생성된 각 비밀번호는 로컬 편집기에서 Git 제외 파일 `.local/p2-demo.env`를 열어 확인하고 공유하지 않는다.
2. 학생이 메뉴를 선택해 주문하고 직원 화면에서 같은 주문번호로 조리 시작 → 준비 완료 → 수령 완료를 처리한다. 학생 화면에서 내 주문을 갱신한다. 취소는 조리 전의 별도 주문에서 확인한다.
3. 시연은 `bash scripts/local.sh stop`으로 종료한다. 시연 DB 볼륨은 유지된다. 날짜가 바뀌면 로컬 start가 누락된 재고를 보완한다. 클라우드 운영 재고와는 별개다.

[선택한 식당](app/data/active-corners.json)은 51장국밥·경성카츠·포포 420·광뚝·비비고고다. [학교 메뉴 스냅샷](app/data/jukjeon-menus.csv) 116개 중 66개를 사용한다. 공급량과 계정은 수업용으로 생성했다.

## 측정값 다시 계산하기

압축을 푼 최상위 폴더에서 Git Bash를 연다. Python 3.13의 표준 라이브러리로 응답 표본과 원장, 복구 기록을 대조한다. 이 명령들은 클라우드에 접속하거나 주문을 보내지 않는다.

```bash
python -B evidence/final/verify.py
python -B evidence/final/intervals.py
python -B evidence/final/capacity.py
python -B evidence/final/recheck13.py
python -B reproduction/verify.py
python -B reproduction/local_stack/verify_result.py
python -B reproduction/availability/verify.py
python -B -m unittest reproduction.test_verify reproduction.local_stack.test_local reproduction.availability.test_availability
```

처음 세 명령은 [12일 측정값](evidence/final/capacity.json), 네 번째는 [13일 재측정값](evidence/final/dec13-comparison.json)을 검산한다. 공통 구간은 매회 첫 600초씩 세 번이다. 총 36,000건 중 700ms 안에 성공한 주문이 33,715건에서 35,804건으로 늘었다. [검산 화면](evidence/final/dec13-screen.png)과 [구간별 대조](evidence/final/recalculation.png)에서 결과를 확인할 수 있다.

## S1

### 12월 11일 · 한쪽 주문 창구가 멈췄을 때

점심 시간에 앱 프로세스 하나가 멈추는 경우와, 학생이 접속한 Nginx 자체가 멈추는 경우를 분리했다. 사전 목표는 장애 명령 후 30초 안에 신규 주문 경로가 회복되는 것이다. 시작 후 30초 동안 정상 주문을 확인하고 150초 동안 1초마다 수량 1의 새 요청을 한 번씩 보냈다. 요청 기한은 4초, 관측 종료 후 수집 여유는 10초였다.

| KST | 관찰 | 결정과 결과 |
|---|---|---|
| 18시 52분 | 첫 앱 시험에서 정지 명령 전달 지연 | 사전 검사가 정지를 거부했다. 150건을 기록하고 승인된 재시험에서 명령을 일찍 전달했다. |
| 19시 02분 24초 | 앱 컨테이너 정지 | Nginx가 남은 앱으로 요청을 전달했다. 10건 연속 성공을 9.19초에 확인했다. |
| 19시 09분 04초 | 기본 VRRP에서 Nginx 정지 | 기존 노드가 VIP를 계속 보유했다. 118.05초에 복구 명령을 보냈다. |
| 19시 14분 | 개선 설정 첫 관측 시작 | 시차가 있는 두 조회를 중복 소유로 오판했다. 복구 명령까지 124.41초로 제한 120초를 넘겨 회차를 중단 처리했다. |
| 19시 30분 11초 | 수정 후 개선 설정 재시험 | 로컬 진입점 검사 실패 후 VIP가 이동했다. 연속 성공을 13.07초에 확인했다. |
| 19시 36분 09초 | 외부 기본 포트 중단 | VPN 시험 클라이언트가 예비 포트를 명시적으로 선택했다. 자동 전환과 구분했다. |
| 19시 45분 | 종료 대조 | VIP 철수, 양쪽 업무 경로와 관측·백업 재개, 원장 및 보호 자원 확인을 마쳤다. |

노드는 살아 있었지만 Nginx가 요청을 받지 못했다. [기본 설정](evidence/day-prep-20261211/configs/edge-app-01-baseline.conf)에 [진입점 확인](evidence/day-prep-20261211/configs/edge-app-01-improved.conf)을 추가했다. [검사 코드](deploy/p7/vip/check-ingress.py)가 2초마다 로컬 응답을 확인한다. [두 설정 생성 코드](deploy/p7/vip/w3.py)와 [회차별 원장](evidence/final/s1-ledger.json)을 함께 볼 수 있다. 예비 노드의 [기본](evidence/day-prep-20261211/configs/edge-app-02-baseline.conf)·[개선 설정](evidence/day-prep-20261211/configs/edge-app-02-improved.conf)도 함께 바꿨다. 첫 회복 시각은 장애 후 시작한 주문 10건이 연속 성공한 구간의 첫 응답 완료 시각이다. 10번째 응답은 연속 성공을 확인한 시각이다.

| 담당 | 기한 | 확인 방법 |
|---|---|---|
| 시험 도구 담당 | 개선 재시험 전, 조치 완료 | 두 노드를 같은 관측 구간에서 확인하고 예외가 나면 관측을 취소하고 즉시 복구한다. 유효 재시험에서 복구 명령 18.05초를 확인했다. |
| 인프라 담당 | 상시 VIP 도입 전 | 관리자 예약 근거와 충돌 점검을 확보하고 소유 노드가 항상 하나인지 재검증한다. |
| 운영 담당 | 다음 장애 훈련 전 | 독립된 외부 경로와 경보 발화·해소 시각을 수집하고 신규 주문 회복과 각각 비교한다. |

## S2

### 12월 12일 · 점심 수요가 10배로 늘었을 때 (KST)

학생 1인당 1분에 메뉴 조회 4회, 주문 1회, 추가 행동 1회를 가정했다. 열 명이 더 한 행동은 주문 2회, 주문 내역 6회, 메뉴 2회다. 전체 요청은 메뉴 70%, 주문 20%, 내역 10%다. 활성 학생을 100명에서 1,000명으로 늘려 10 → 100 RPS, 신규 주문 2 → 20 TPS의 수요를 만들었다.

성공한 메뉴 조회의 p95는 300ms 이하, 신규 주문은 700ms 이하, 요청 실패율은 1% 미만을 목표로 정했다. 30분 요청 성공률 SLO는 99% 이상이다. 성공 응답이 사라진 구간에서 지연을 0으로 기록하지 않았다.

| 시각 | 관찰과 조치 |
|---|---|
| 00시 25분 | 앱 2대, 10 RPS 본 측정 30분을 시작했다. 18,000건 모두 성공했다. |
| 07시 50분 · 08시 15분 · 08시 35분 | 발생기 전송 누락 문제를 분리한 뒤 100 RPS 본 측정을 각각 10분씩 진행했다. 세 회 모두 마지막 4분의 성공 응답이 0건이었다. |
| 10시 11분 | Terraform으로 app-03과 전용 NTP 송신 규칙을 추가했다. |
| 11시 29분 | Nginx 두 대에 차례로 3번 앱을 등록했다. 같은 로그인 세션에서 내역을 21회 읽고 여섯 경로와 주문 11건을 대조했다. |
| 11시 50분 | Prometheus가 세 번째 앱을 포함한 설정을 다시 읽었다. 노드 6개와 Grafana의 14개 질의를 확인했다. |
| 15시 10분 | 일반 접근을 막고 시험 DB와 전용 계정을 사용하는 세 앱의 시험 조건을 확인했다. |
| 15시 25분 · 15시 45분 · 16시 05분 | 100 RPS를 10분, 10분, 30분간 측정했다. 마지막 회의 첫 10분만 공통 비교에 썼다. |
| 16시 41분 | 시험 DB를 기준 사본으로 되돌리고 두 업무 진입점 재개를 확인했다. |
| 21시 51분 ~ 23시 16분 | 별도의 원인 분석 회차에서 계측 OFF·ON을 각각 10분씩 측정한 뒤 기존 업무 이미지로 복귀했다. |

### 12월 13일 · 한 요청 안에서 DB 연결 재사용 (KST)

| 시각 | 실제 작업 | 확인한 근거 |
|---|---|---|
| 09시 50분경 | 주 DB에서 만든 암호화 사본 두 개를 독립 복원했다. | [시험 전후 사본](evidence/final/dec13-recovery.json) |
| 10시 07~18분 | 시험 전환 뒤 첫 초기화 전 쓰기 차단 요청이 거절됐다. 실제 권한과 DB 양쪽을 대조하고 초기화를 마쳤다. | [중단과 재개](evidence/final/dec13-stops.json) |
| 10시 30분, 10시 55분, 11시 20분 | 100 RPS를 차례로 10·10·30분 측정했다. | [1회](evidence/final/cloud13-growth-1.json) · [2회](evidence/final/cloud13-growth-2.json) · [3회](evidence/final/cloud13-growth-3.json) |
| 12시 05분부터 | 10 RPS에서 제어기가 마지막 응답 시각을 거절했다. 원자료와 관측 시계를 대조해 추가 발송 없이 검산했다. 25·50 RPS도 통과했다. | [시각과 완료 건수](evidence/final/dec13-window-clocks.json) |
| 13시 10~22분 | 100 RPS 5분 측정 뒤 복귀 중 유휴 확인 응답이 불확실했다. 두 앱은 이미 복귀했다. 상태 대조 후 app-03만 복귀했다. | [이미지 및 원장 대조](evidence/final/dec13-control-peak-100.json) |
| 13시 35분부터 | 당일 사본으로 100 RPS 10분 재확인 후 시험 DB만 정리했다. 기존 이미지·업무 경로와 백업을 확인했다. | [10분 재확인](evidence/final/cloud13-confirm-100.json) · [업무 복귀 시각과 결과](evidence/final/dec13-closure.json) |

5분씩 측정한 구간별 원자료는 [10](evidence/final/cloud13-peak-10.json) · [25](evidence/final/cloud13-peak-25.json) · [50](evidence/final/cloud13-peak-50.json) · [100 RPS](evidence/final/cloud13-peak-100.json)에서 확인한다.

앱 2대일 때 첫 노드의 CPU 사용률은 100%에 이르렀고 웹 대기열은 약 2,000건까지 늘었다. 3대로 늘려 대기열이 줄어도 주문 지연 목표는 넘었다. [신규 주문 12,000건](evidence/p9/order-diagnostics-20261212/results.json)에서 두 연결을 얻는 구간이 앱 처리 시간 합계의 91.24%였다. 연결 준비와 스케줄링이 포함된 값이다. [인증을 마친 뒤 같은 연결을 다시 쓰도록 수정](evidence/final/connection.diff)하고 [자원 사용량](evidence/final/dec13-resource-comparison.json)과 [오류와 중단 내역](evidence/final/dec13-stops.json)을 대조했다.

다음 배포 전에는 같은 요청을 반복해 주문·재고·이력과 미확인 커밋을 함께 검사한다. 부하를 더 높이기 전 [단계별 시험](scenarios/peak_run.py)에서 발송 누락, 대기열, 시간 초과를 확인하고 포화 시 요청을 제한할 기준을 정해야 한다.

## 독립 환경의 재현과 복구

| 확인한 질문 | 실측 결과 |
|---|---|
| Terraform으로 지우고 다시 만들면 같은 결과가 나오는가? | [첫 콘솔](evidence/final/repro-console-1.png)과 [두 번째 콘솔](evidence/final/repro-console-2.png)에서 새 VM의 부팅 식별값과 최초 주문 201, 재시도 200, 품절 409를 확인했다. [두 번의 자원 반환](evidence/final/reproduction.json) 후 기존 VM과 망·볼륨·규칙이 보존됐다. |
| 쓰기 대상을 바꿀 때 중복 주문이 생기는가? | [격리된 로컬 MariaDB 전환](evidence/final/promotion.json) 네 번에서 확정 주문이 유지됐다. 새 주문까지 1.738~2.450초 걸렸고 이전 주문 재시도와 신규 주문 재시도 모두 수량을 추가 차감하지 않았다. |
| 두 DB가 사라져도 취소와 수령 내역을 복원할 수 있는가? | [Terraform으로 로컬 자원 12개를 다시 생성](evidence/final/local-stack.json)한 뒤 16개 테이블을 대조했다. 복원·대조 2.304초, 같은 시작점에서 주문 확인까지 3.655초였다. |
| 주 DB가 멈추면 마지막 주문은 남는가? | [복제 지연과 강제 종료](evidence/final/local-stack.json)를 구분했다. 지연 시 승격을 거부했다. 따라잡은 뒤 강제 종료 시 확정 주문 4건이 유지됐다. 복귀 후 주문 6건, 취소 1건, 재고 차감 5개였다. |

12월 6일에는 [업무 DB](evidence/ops-independent-restore-20261206/restore-work.json), [시험 DB](evidence/ops-independent-restore-20261206/restore-benchmark.json), [관측 데이터](evidence/ops-independent-restore-20261206/restore-ops.json)를 격리 복원해 사본과 대조했다.

[격리망과 VM](reproduction/terraform/main.tf)에서는 합성 주문 경로를 확인했다. [로컬 12개 자원](reproduction/local_stack/main.tf)에서는 실제 앱과 DB를 이용해 복원과 [추가 장애 시험](evidence/final/availability-checks.json)을 진행했다. 운영 환경의 [공통 장애 지점](docs/figures/failure-domains.svg)은 보고서 부록 D에 정리했다.

## 전체 검사 경로

원격 실행 전에는 별도로 검토한 보호 대상 목록의 UUID를 정렬하고 줄바꿈(LF, 마지막 줄바꿈 제외)으로 연결한 뒤 UTF-8 기준 SHA-256을 계산한다. `protected_vm_ids`와 대조할 이 값을 `protected_vm_ids_sha256`에 넣는다. 목록이 비었거나 검토값과 다르면 실행을 중단한다. 실제 식별자는 공개하지 않는다.

재현 시험 기록의 `vm_delta`는 시험 시작 시점에서 달라진 VM 수다. 별도 VM이 실행 중이면 1, 자원을 반환한 뒤에는 0이다.

Docker Desktop, Git Bash, Python 3.13 환경에 개발 의존성을 설치한다. 실제 VM에 연결하는 운영 도구의 입력과 인증 자료는 제공하지 않는다.

```bash
python -m venv .venv
.venv/Scripts/python.exe -m pip install -r requirements-dev.txt
bash scripts/check-abcde.sh
bash evidence/final/guards-offline.sh
bash scripts/check-remote-local.sh
CAMPUS_TRIAL_INTEGRATION=1 .venv/Scripts/python.exe -B -m pytest -q tests/test_trial_inventory.py -k test_mariadb_
bash scripts/check-recovery-crypto.sh
bash recovery/test-drill.sh
bash scripts/check-replica-transition-integration.sh
```

각 통합 검사는 자체 로컬 컨테이너를 만들고 종료한다. 별도 [W3·S1 검사](evidence/final/guards-offline.sh)는 앞 단계에서 만든 검사 이미지를 쓴다. 12월 11일용 도구가 오늘의 실행을 거부하는지 먼저 확인하고, 격리된 단위 시험 7건에서만 당시 날짜를 모의한다. E 시험은 한국 영업일이 바뀌기 전에 마칠 수 있을 때 시작한다. 당일 사본 조건에 실패하면 기존 실행을 보존하고 새 날짜의 격리 환경에서 처음부터 다시 검사한다.

[인프라 코드](terraform/instances.tf)는 W9 방식의 `terraform.tfvars.example`과 예시 입력만 제공한다. API 값과 state를 소스, 코드 리뷰 또는 제출본에 넣지 않는다. Terraform 1.13.5, TFLint 0.59.1과 provider 0.5.0의 로컬 미러를 갖춘 경우에는 `bash scripts/check-infra-local.sh`를 쓴다. 실행 파일 위치는 `.local/p3-tools/bin`, 미러는 `.local/p3-tools/mirror`다. 미러가 없는 별도 디렉터리에서는 다음과 같이 공급자 설치와 모의 계획 검사를 수행한다.

```bash
cd terraform
terraform fmt -check -recursive
terraform init -backend=false -input=false -lockfile=readonly
terraform validate
tflint --recursive
terraform test
```

[당일 재고 중복 방지와 복구 검사](evidence/final/cloud-demo-20261213/checks.json) · [수정 전후 검사 기록](evidence/final/dec13-checks.json) · [계측 이미지 검증](evidence/final/roundtrip.json) · [로컬 비교 재현](evidence/final/local-runs.json)

[GitHub Actions 설정](.github/workflows/infrastructure.yml)은 코드 변경 시 형식, 구성, TFLint, 모의 계획을 검사한다. [정적 분석 화면](evidence/p3/tflint-check.png)과 [정책 검사](terraform/tests/p3.tftest.hcl)를 참고한다. 실제 배포 때에는 격리망과 기본 VM을 먼저 구성하고 접근 경로, DB와 앱, 관측·백업을 차례로 연결했다. 이후 전용 발생기와 세 번째 앱을 추가했다. 인증값과 상태 파일은 포함하지 않는다.
