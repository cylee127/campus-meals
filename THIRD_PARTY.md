# 외부 소프트웨어와 자료 출처

실행 환경의 기준일은 2026년 11월 29일이다. 12월 13일 [버전과 라이선스 대조](evidence/final/dec13-checks.json)에서 의존성 23종을 다시 확인했다. 아래 버전은 해당 시험의 사용 기록이다. 제출 ZIP의 소프트웨어 산출물은 프로젝트 소스·설정·잠금 파일이다. 외부 컨테이너 이미지, Python 가상환경·배포 패키지, Terraform·provider·TFLint 실행 파일은 ZIP에서 제외한다. 실행 시에는 [Python 의존성](requirements.txt), [시험 의존성](requirements-dev.txt), [Dockerfile](Dockerfile), [Compose 설정](compose.yaml), [provider 잠금 파일](terraform/.terraform.lock.hcl)에 따라 별도로 설치한다.

## 실행 환경·서버·인프라 도구

| 구성 요소 | 사용 버전 | 라이선스와 원문 |
|---|---|---|
| CPython | 로컬 3.13.2 · 컨테이너 3.13.9 (`python:3.13.9-slim-bookworm`) | CPython은 PSF 라이선스 및 배포판 안에 명시된 제3자 고지를 따른다. Debian 기반 이미지의 구성 패키지에는 각 패키지의 라이선스가 적용된다. [Python 라이선스·고지](https://docs.python.org/3.13/license.html) · [공식 이미지](https://hub.docker.com/_/python) |
| MariaDB Server | `mariadb:11.4.8` | 서버는 GNU GPL v2. 앱의 연결 라이브러리는 아래 표의 PyMySQL이다. [서버 11.4.8 COPYING](https://github.com/MariaDB/server/blob/mariadb-11.4.8/COPYING) · [공식 이미지](https://hub.docker.com/_/mariadb) |
| Redis Community Edition | `redis:7.4.7-alpine` | **RSALv2 또는 SSPLv1**. 버전 7.4 계열의 두 조건 중 하나를 선택하는 배포 방식이다. Alpine 포함 패키지별 고지는 이미지에 따른다. 앱의 Python 클라이언트는 MIT다. [Redis 버전별 조건](https://redis.io/legal/licenses/) · [공식 이미지](https://hub.docker.com/_/redis) |
| Terraform CLI | 1.13.5 | Business Source License 1.1(BUSL-1.1). 추가 사용 허용 범위와 변경일·변경 후 라이선스가 버전별 원문에 명시돼 있다. [1.13.5 LICENSE](https://github.com/hashicorp/terraform/blob/v1.13.5/LICENSE) |
| Docker Terraform provider | 3.6.2 | [MPL-2.0 원문](https://github.com/kreuzwerker/terraform-provider-docker/blob/v3.6.2/LICENSE) · [배포판](https://github.com/kreuzwerker/terraform-provider-docker/releases/tag/v3.6.2). 독립 로컬 스택에 사용했다. 공급자 본체는 수정·동봉하지 않고 직접 작성한 설정과 버전 잠금 정보만 포함한다. |
| CloudStack Terraform provider | 0.5.0 | Apache-2.0. 실제 설치 패키지에 포함된 `LICENSE` 원문과 대조했다. [provider 0.5.0](https://github.com/cloudstack/terraform-provider-cloudstack/tree/v0.5.0) |
| TFLint / 내장 Terraform ruleset | 0.59.1 / 0.13.0 | TFLint는 주로 MPL-2.0이고 일부 Terraform 유래 파일은 BUSL-1.1이다. 배포 실행 파일에 두 라이선스가 적용된다. 내장 ruleset 자체는 MPL-2.0이다. [TFLint 0.59.1 고지](https://github.com/terraform-linters/tflint/tree/v0.59.1#license) · [ruleset 0.13.0](https://github.com/terraform-linters/tflint-ruleset-terraform/tree/v0.13.0) |
| Docker Compose | `v2.38.2-desktop.1` (로컬 확인) | upstream Compose는 Apache-2.0. Docker Desktop 사용에는 해당 제품 약관이 별도로 적용된다. [Compose](https://github.com/docker/compose) · [Docker Desktop 약관](https://docs.docker.com/subscription/desktop-license/) |
| Git for Windows | 2.56.1.windows.1 (로컬 확인) | Git 본체는 GPL-2.0, Git Bash 등 함께 설치된 구성요소는 각각 해당 고지를 따른다. [Git 라이선스](https://git-scm.com/about/free-and-open-source) · [Git for Windows](https://gitforwindows.org/) |
| Solid Cloud 게스트 OS | Ubuntu 24.04 템플릿 | Ubuntu 구성 패키지는 개별 라이선스를 따른다. 학교가 제공한 템플릿으로 VM을 생성했다. [Ubuntu 라이선스 정책](https://ubuntu.com/legal/intellectual-property-policy) |

## Python 패키지

아래 버전과 라이선스는 실행·시험 환경의 배포 메타데이터(`*.dist-info/METADATA`)와 해당 패키지의 `LICENSE`를 기준으로 확인했다. 패키지 이름은 각 릴리스의 공식 배포 페이지로 연결된다.

| 패키지 출처 | 버전 | 라이선스 | 용도 |
|---|---|---|---|
| [Flask](https://pypi.org/project/Flask/3.1.3/) | 3.1.3 | BSD-3-Clause | 웹 앱 |
| [PyMySQL](https://pypi.org/project/PyMySQL/1.2.4/) | 1.2.4 | MIT | MariaDB 접속용 Python 클라이언트 |
| [redis](https://pypi.org/project/redis/6.4.0/) | 6.4.0 | MIT | Redis 접속용 Python 클라이언트(redis-py) |
| [blinker](https://pypi.org/project/blinker/1.9.0/) | 1.9.0 | MIT | 앱 의존성 |
| [click](https://pypi.org/project/click/8.5.1/) | 8.5.1 | BSD-3-Clause | 앱 의존성 |
| [Gunicorn](https://github.com/benoitc/gunicorn/blob/23.0.0/LICENSE) | 23.0.0 | MIT | 기본 edge 2대와 추가 앱 1대에서 실행하는 WSGI 서버. 배포 이미지의 dist-info/LICENSE와 실행 버전을 확인했다. |
| [itsdangerous](https://pypi.org/project/itsdangerous/2.2.0/) | 2.2.0 | BSD-3-Clause | 앱 의존성 |
| [Jinja2](https://pypi.org/project/Jinja2/3.1.6/) | 3.1.6 | BSD-3-Clause | HTML 템플릿 |
| [MarkupSafe](https://pypi.org/project/MarkupSafe/3.0.4/) | 3.0.4 | BSD-3-Clause | 앱 의존성 |
| [Werkzeug](https://pypi.org/project/Werkzeug/3.1.9/) | 3.1.9 | BSD-3-Clause | 앱 의존성 |
| [mypy](https://pypi.org/project/mypy/1.20.2/) | 1.20.2 | MIT | 타입 검사 |
| [pytest](https://pypi.org/project/pytest/9.0.3/) | 9.0.3 | MIT | 회귀·통합 시험 |
| [ruff](https://pypi.org/project/ruff/0.15.1/) | 0.15.1 | MIT | 린트·포맷 검사 |
| [types-PyMySQL](https://pypi.org/project/types-PyMySQL/1.2.4.20261116/) | 1.2.4.20261116 | Apache-2.0 | 타입 스텁 |
| [colorama](https://pypi.org/project/colorama/0.4.6/) | 0.4.6 | BSD-3-Clause | Windows 시험 의존성 |
| [iniconfig](https://pypi.org/project/iniconfig/2.3.1/) | 2.3.1 | MIT | 시험 의존성 |
| [librt](https://pypi.org/project/librt/0.17.0/) | 0.17.0 | MIT | 타입 검사 의존성 |
| [mypy_extensions](https://pypi.org/project/mypy_extensions/1.2.0/) | 1.2.0 | MIT | 타입 검사 의존성 |
| [packaging](https://pypi.org/project/packaging/26.4/) | 26.4 | Apache-2.0 또는 BSD-2-Clause | Gunicorn 실행 및 시험 의존성 |
| [pathspec](https://pypi.org/project/pathspec/1.1.1/) | 1.1.1 | MPL-2.0 | 시험 의존성 |
| [pluggy](https://pypi.org/project/pluggy/1.7.0/) | 1.7.0 | MIT | 시험 의존성 |
| [Pygments](https://pypi.org/project/Pygments/2.21.0/) | 2.21.0 | BSD-2-Clause | 시험 의존성 |
| [typing_extensions](https://pypi.org/project/typing_extensions/4.16.0/) | 4.16.0 | PSF-2.0 | 타입 검사 의존성 |

## 클라우드 서비스·관측·복원에 사용한 구성 요소

| 구성 요소 | 버전·사용 위치 | 라이선스와 확인 근거 |
|---|---|---|
| Docker Engine / Compose | Ubuntu 과제 게스트의 `docker.io 29.1.3-0ubuntu3~24.04.2`와 `docker-compose-v2 2.40.3+ds1-0ubuntu1~24.04.1` | upstream 코드는 Apache-2.0. 게스트의 dpkg 버전과 두 패키지의 copyright 파일을 대조했다. 번들 구성 요소는 해당 패키지의 개별 고지를 따른다. [Moby](https://github.com/moby/moby/blob/master/LICENSE) · [Compose](https://github.com/docker/compose/blob/main/LICENSE) |
| NGINX Open Source | 양쪽 과제 edge의 `nginx:1.28-alpine`. 사용한 이미지의 NGINX 바이너리는 1.28.3 | BSD-2-Clause. Alpine 패키지와 TLS 라이브러리 등은 각 원문의 조건을 따른다. [NGINX 라이선스](https://nginx.org/LICENSE) |
| Keepalived | Ubuntu 24.04 로컬 검증 패키지 `1:2.2.8-1build2`. 두 edge용 오프라인 구성 검사 | GPL-2.0-or-later. Ubuntu 패키지의 `/usr/share/doc/keepalived/copyright`를 확인했다. [프로젝트](https://www.keepalived.org/) · [격리 검사](evidence/final/checks.json) · [전환 시험](evidence/final/s1.json) |
| Prometheus / promtool | `prom/prometheus:v3.5.0`. PC 컨테이너 검증과 ops Compose 설정 | Apache-2.0. 운영 데이터 볼륨 마운트 후 ops에 배치하는 설정이다. [Prometheus 3.5.0 라이선스](https://github.com/prometheus/prometheus/blob/v3.5.0/LICENSE) |
| Prometheus Node Exporter | 게스트 바이너리 1.7.0, Ubuntu 패키지 `1.7.0-1ubuntu0.3` | Apache-2.0. Ubuntu 저장소의 패키지에서 가져온 실행 파일의 버전을 게스트에서 확인했다. [Node Exporter](https://github.com/prometheus/node_exporter) · [Ubuntu 패키지](https://packages.ubuntu.com/noble/prometheus-node-exporter) |
| Grafana OSS | `grafana/grafana:12.3.0`. PC 관측 검증과 ops 대시보드 프로비저닝 설정 | Grafana OSS의 주 라이선스는 AGPL-3.0. 개별 하위 구성 요소의 고지도 해당 배포판에 따른다. [12.3.0 라이선스](https://github.com/grafana/grafana/blob/v12.3.0/LICENSE) · [Grafana 라이선스 안내](https://grafana.com/licensing/) |
| OpenSSL | Git Bash 3.5.9, 과제 Ubuntu primary 패키지 `3.0.13-0ubuntu3.5`. TLS 및 복구용 CMS 암호화·복호화 | OpenSSL 3.x는 Apache-2.0이다. MariaDB 이미지의 `mariadb-dump`, `mariadb` 클라이언트도 백업과 복원에 사용한다. [OpenSSL 버전별 라이선스](https://openssl-library.org/source/license/) · [MariaDB 11.4.8](https://github.com/MariaDB/server/tree/mariadb-11.4.8) |

P8 요청 생성기와 P9·P10 검증에는 저장소의 Python·셸 코드와 앞서 기록한 Terraform 도구를 사용한다. GitHub Actions 워크플로는 `actions/checkout@v4`(MIT), `hashicorp/setup-terraform@v3`(MPL-2.0), `terraform-linters/setup-tflint@v4`(MIT)를 참조한다. 태그는 설정에 지정한 메이저 버전이다. [워크플로](.github/workflows/infrastructure.yml) · [checkout 고지](https://github.com/actions/checkout/blob/v4/LICENSE) · [setup-terraform 고지](https://github.com/hashicorp/setup-terraform/blob/v3/LICENSE) · [setup-tflint 고지](https://github.com/terraform-linters/setup-tflint/blob/v4/LICENSE)

## 수업 자료·메뉴 자료

| 출처 | 사용 범위와 확인한 조건 |
|---|---|
| 단국대학교 인프라 설계 및 구축 수업 저장소 `dku-infra-course/lab1` · 커밋 `911677ff2bcef1ff7798eacabf924b63aa41d6c2` | W3의 격리망·포워딩, W5의 메뉴 조회 캐시 패턴, W9의 tfvars·출력, W10의 Compose 절차를 설계에 참고했다. 해당 커밋의 전체 파일 목록에서 LICENSE·COPYING·NOTICE 이름의 파일은 확인되지 않았다. 별도 코드 재배포 허가는 미확인이다. 수업 원본 파일·PDF는 제출 범위에서 제외하고, 원문을 전재할 경우 사용 조건을 먼저 확인한다. [고정 커밋](https://github.com/dku-infra-course/lab1/tree/911677ff2bcef1ff7798eacabf924b63aa41d6c2) |
| 단국대학교 죽전캠퍼스 푸드코트 메뉴 · 2026-11-18 스냅샷 | 학교 페이지에서 확인한 코너·메뉴·가격·판매 상태를 CSV로 정리했다. 10개 코너의 116개 메뉴·옵션 중 지정한 5곳의 66개를 시연한다. 출처 페이지에 단국대학교 저작권 표시가 있으며, 별도의 개방 데이터 라이선스나 재배포 허가는 확인되지 않았다. 제출 범위를 넓히거나 공개 배포할 때 메뉴 표와 브랜드 자료의 사용 조건을 확인한다. [학교 메뉴 안내](https://www.dankook.ac.kr/web/kor/1947_commons) · [사용한 CSV](app/data/jukjeon-menus.csv) |

시크릿 검사에는 Gitleaks v8.24.2의 공식 컨테이너를 로컬에서 사용했다. 실행 파일과 이미지는 제출 후보에서 제외한다. [Gitleaks 소스·MIT 라이선스](https://github.com/gitleaks/gitleaks/blob/v8.24.2/LICENSE)

외부 소스, 이미지 또는 바이너리를 이후 제출물에 추가할 때 해당 버전의 라이선스·저작권 고지와 재배포 조건을 다시 확인한다.

## 2026-12-13 제출본에서 덧붙인 자료

앱·DB·Terraform의 고정 버전은 위 표, 의존성 파일과 잠금 파일을 따른다. 별도 진단 도구는 프로젝트 Python과 표준 라이브러리로 구현했다. 검토 과정에 사용한 프로그램과 외부 폰트 파일, 수업 원문은 아카이브에 넣지 않았다. 보고서에는 직접 작성한 도식과 프로젝트 실행 화면, 제출용으로 선별한 수치만 사용했다.

| 출처와 도구 | 사용 범위와 조건 |
|---|---|
| [AWS Lightsail 요금](https://aws.amazon.com/lightsail/pricing/) · [FAQ](https://aws.amazon.com/lightsail/faq/) · [리전](https://docs.aws.amazon.com/lightsail/latest/userguide/understanding-regions-and-availability-zones-in-amazon-lightsail.html) | 2026-12-12 확인하고 12월 13일 재대조한 공개 단가로 월 등가 비용을 계산했다. 기초 단가와 계산 근거만 사용했다. |
| [Mistune 3.2.1](https://pypi.org/project/mistune/3.2.1/) · [Beautiful Soup 4.14.3](https://pypi.org/project/beautifulsoup4/4.14.3/) | 문서 변환과 링크 확인용 로컬 도구. 설치 메타데이터는 각각 BSD-3-Clause와 MIT다. |
| [PyMuPDF 1.25.4](https://pypi.org/project/pymupdf/1.25.4/) | PDF 점검용. 설치 정보에 AGPL 3.0 및 Artifex 상용 라이선스 선택지가 표시된다. 도구를 서비스나 배포 소스에 포함하지 않는다. |
| [Chrome](https://www.google.com/chrome/terms/) · [Noto Sans KR](https://github.com/google/fonts/blob/main/ofl/notosanskr/OFL.txt) | 로컬 문서 렌더링과 페이지 확인에 사용했다. 서체 라이선스는 SIL OFL 1.1이다. 브라우저와 폰트 설치본을 제공하지 않는다. |
| 단국대학교 인프라 설계 및 구축 실습 W4·W14 · 수업 저장소 `047c3c8` | W4 자료 20·22·41~42쪽과 [Nginx 구성 순서](https://github.com/dku-infra-course/lab1/blob/047c3c883e5a51e7db06685155026ac89ee3840b/week04/README.md), W14 자료 14·17·19~20쪽과 [백업](https://github.com/dku-infra-course/lab1/blob/047c3c883e5a51e7db06685155026ac89ee3840b/week14-incident/backup/backup.sh)·[복원](https://github.com/dku-infra-course/lab1/blob/047c3c883e5a51e7db06685155026ac89ee3840b/week14-incident/backup/restore.sh)의 절차를 참고했다. 별도 재배포 허가는 확인하지 않았다. 원본 파일은 포함하지 않았다. |
| 단국대학교 인프라 설계 및 구축 W13·W14 강의와 실습 | 경보 지속 조건, 백업과 격리 복원의 구분, 장애 타임라인과 재발 방지 항목을 설계에 반영했다. 원본 슬라이드, 실습 파일 또는 강의 캡처를 싣지 않았다. |

### 제출 소스와 설치본 대조

[실행 의존성](requirements.txt)과 [검사 의존성](requirements-dev.txt)에서 조건과 중복을 구분해 Python 패키지 23개의 이름, 고정 버전, 출처 링크와 라이선스 기재 여부를 확인했다. Windows 가상환경의 22개와 네트워크를 차단한 Linux 검사 이미지의 22개가 각각 일치했다. Gunicorn은 Linux 이미지에서, Colorama는 Windows에서 확인했다. 명칭을 다시 확인할 때 Windows 설치본의 라이선스 메타데이터와 분류, 동봉된 LICENSE 문구를 확인했다. Linux 전용 Gunicorn 23.0.0은 검사 이미지에서 MIT로 확인했다. 버전 고정표와 명시한 23개의 이용 조건은 서로 일치했다.

원자료의 외부 재배포 조건은 전부 확인되지 않았다. 이 묶음은 수업 평가용으로 제한한다. 상용 전환·공개 저장소 전환 시에는 학교 메뉴 자료 이용 허락과 배포 구성의 라이선스를 다시 확인한다.

### 한글 양식과 그림

- 표지는 작성자가 제공한 수업용 한글 양식을 사용했다. 교표의 출처는 양식에 포함된 단국대학교 교표다. 로고나 학교의 공식 서비스를 별도로 배포하지 않는다. 상표와 도안의 외부 사용 권한까지 확인하지는 않았다.
- 보고서의 배치도·요청 경로·성능 그래프는 이 과제의 구성과 요청별 측정값으로 작성했다. 새 화면 세 장은 과제 앱의 HTML과 CSS로 표시한 결과다. 계정명과 인증 정보, 검증 이전 주문을 제거했다.
- 한컴오피스로 HWPX와 PDF를 출력했다. 로컬 렌더링 및 검증에 사용한 Chrome, PyMuPDF, lxml과 한컴오피스 프로그램 원본은 포함하지 않는다.
- [검산 화면](evidence/final/dec13-screen.png)은 이 프로젝트의 비식별 표본과 독립 검산 결과를 표시한 것이다. 외부 관측 화면을 복제하지 않았다.

### 독립 재현 실험의 소프트웨어와 화면

| 구성 요소와 사용 위치 | 버전·출처·조건 | 제출 범위 |
|---|---|---|
| [Python sqlite3](https://docs.python.org/3/library/sqlite3.html)와 [SQLite](https://sqlite.org/copyright.html) | 로컬 시험은 CPython 3.13.9와 SQLite 3.40.1이다. CPython의 모듈에는 Python의 고지가 적용되며 SQLite 프로젝트는 자체 코드의 퍼블릭 도메인 제공을 명시한다. | [내부 시험 프로그램](reproduction/terraform/guest/probe.py)만 포함한다. Ubuntu VM에서는 배포판의 기본 Python과 SQLite를 사용했고 세부 버전은 수집하지 않았다. |
| [cloud-init](https://github.com/canonical/cloud-init)과 [systemd](https://github.com/systemd/systemd) | 두 콘솔에서 Ubuntu 24.04.3 LTS를 확인했다. cloud-init의 Apache-2.0과 systemd 구성 요소별 LGPL-2.1·GPL-2.0 등 배포판 고지를 따른다. 게스트 패키지별 빌드 번호는 미수집이다. | 자체 초기화 설정과 서비스 단위 파일만 제공한다. OS·패키지·디스크 이미지는 제외했다. |
| [최초 생성](evidence/final/repro-console-1.png)과 [재생성](evidence/final/repro-console-2.png) | 작성자가 직접 연 과제용 웹 콘솔의 시험 결과다. 부팅 식별값은 SHA-256 앞 12자다. | 인증값이 없는 결과 부분만 사용했다. 학교 웹사이트 화면이나 브라우저 세션 정보는 포함하지 않았다. |

### 사용과 배포를 구분한 검토

- [MariaDB 11.4.8의 GPLv2 §3](https://raw.githubusercontent.com/MariaDB/server/mariadb-11.4.8/COPYING)에 따라 실행본을 배포할 때에는 대응 소스 제공 등 해당 조항의 조건을 확인해야 한다. 이 과제는 외부 서버 이미지를 실행하며 서버 실행본을 재배포하지 않는다.
- [Grafana 12.3.0의 AGPLv3 §13](https://raw.githubusercontent.com/grafana/grafana/v12.3.0/LICENSE)은 수정한 프로그램을 네트워크로 제공할 때 원격 사용자가 대응 소스를 받을 기회를 제공하도록 한다. 여기서는 원본 이미지에 별도 대시보드와 설정을 연결했다.
- [Redis 공식 조건표](https://redis.io/legal/licenses/)에서 7.4는 RSALv2 또는 SSPLv1이다. 수업용 앱 내부 캐시로 사용했다. Redis 자체를 외부 서비스로 제공하거나 재배포하는 경우 사용할 조건을 먼저 다시 검토해야 한다.
- [Terraform 1.13.5](https://raw.githubusercontent.com/hashicorp/terraform/v1.13.5/LICENSE)는 로컬에서 학교 자원을 구성하는 데 사용했다. 자체 HCL과 잠금 파일만 포함한다. 강의 자료, 상용 도구, 외부 이미지와 런타임은 제출하지 않는다.

### 로컬 통합 시험의 출처와 배포 범위

- Terraform 1.13.5와 Docker 공급자 3.6.2로 내부망과 컨테이너를 관리했다. Docker Engine 28.3.2, Nginx 1.28 Alpine, MariaDB 11.4.8, Redis 7.4.7 Alpine을 사용했다. Git Bash OpenSSL 3.5.9의 CMS 기능과 Python 표준 라이브러리 HMAC을 함께 사용했다. [OpenSSL 3.5.9 라이선스](https://github.com/openssl/openssl/blob/openssl-3.5.9/LICENSE.txt)
- [의존성 대조표](evidence/final/stack-checks.json)에는 설치한 패키지 이름·버전·라이선스 파일의 해시를 기록했다. Windows 22종과 Linux 22종 중 21종은 공통이다. Gunicorn은 Linux, Colorama는 Windows에서 확인했다. 메타데이터에 SPDX 식별식이 없는 경우 버전 및 배포판 라이선스 파일과 이 문서의 조건을 대조했다.
- 학교 자료는 메뉴·가격 확인 및 수업 실습의 설계 참고에 사용했다. 이 과제의 평가 범위를 넘어 학교 원문, 로고, 외부 프로그램이나 이미지를 공개·상업 배포할 권한을 주장하지 않는다.
- [장애 지점별 경로](docs/figures/failure-domains.svg)는 이 프로젝트의 서비스 구성과 시험 결과로 작성했다. 폰트 파일은 배포하지 않는다. [추가 장애 시험](reproduction/availability/verify.py)은 기존 이미지와 Python 표준 라이브러리를 사용하며 별도 바이너리를 포함하지 않는다.
