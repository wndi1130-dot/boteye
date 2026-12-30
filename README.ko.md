<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/brand/hero-dark.svg">
  <img src=".github/brand/hero-light.svg" alt="BotEye. AI 크롤러 눈으로 내 페이지 보기. 읽히는 줄은 꽉 차 있고 스크립트로만 나오는 줄은 빈 윤곽선으로 그린 페이지 그림." width="100%">
</picture>

# BotEye

[![CI](https://github.com/wndi1130-dot/boteye/actions/workflows/ci.yml/badge.svg)](https://github.com/wndi1130-dot/boteye/actions/workflows/ci.yml)

자바스크립트를 안 돌리는 크롤러는 서버가 보낸 HTML만 봄. 글이 스크립트가 돈 뒤에야 나오는 페이지라면 사람 눈에는 꽉 차 보여도 `OAI-SearchBot`, `Claude-SearchBot`, `PerplexityBot` 같은 AI 검색 봇에게는 빈 페이지일 수 있음. 그걸 잡아내려고 `boteye`를 만들었음. 그런 크롤러처럼 페이지를 받아 와서 읽을 수 있는 글이 얼마나 되는지 재고, 통과인지 실패인지 이유와 함께 알려 줘서 CI에 그대로 넣을 수 있음.

[English](README.md) / [한국어](README.ko.md) · [사용법](docs/usage.md) · [측정 기록](docs/measurements.md) · [설계](docs/design.md) · [에이전트 스킬](skills/) · [크롤러 목록](registry/crawlers.toml)

## 검사하는 것

게이트를 전부 통과해야 페이지가 통과함. 떨어진 게이트는 무엇을 봤고 어느 기준에 못 미쳤는지 같이 알려 줌.

| 게이트 | 떨어지는 경우 |
|---|---|
| `G_HTTP_OK` | 상태 코드가 200~299 밖임 |
| `G_ROBOTS_SEARCH_ACCESS` | `robots.txt`가 검색 봇이나 답변용으로 페이지를 가져가는 봇을 막거나, 막는지 확인이 안 됨 |
| `G_INDEXABLE_META` | 페이지에 `noindex` 지시가 있음 |
| `G_NON_JS_VISIBILITY` | 자바스크립트 없이 남는 글이 너무 적거나, HTML 대부분이 스크립트임 |
| `G_CANARY_FACTS` | `--expect`로 넘긴 문구가 원본 HTML에 없음 |
| `G_JSONLD_GROUNDING` | JSON-LD 구조화 데이터가 안 읽히거나, 가리키는 곳이 없거나, 중간에 잘려 있음 |
| `G_NO_HIDDEN_INJECTION` | 숨긴 요소 안에 LLM을 노린 지시문이 있음 |
| `G_ANTI_CLOAKING_EQUIVALENCE` | `--render-chrome`을 켰을 때 사람에게 보이는 사실이 크롤러에게는 안 보임 |

`--render-chrome`을 켜면 BVR(Bot-Eye Visibility Ratio)도 알려 줌. 스크립트가 돈 뒤 브라우저에 보이는 글 가운데 원본 HTML에 이미 들어 있던 비율임.

종료 코드는 `0` 통과, `2` 게이트 실패, `1` 실행 자체 실패임. 어디서도 모델을 부르지 않아서 같은 입력이면 늘 같은 판정이 나옴. `main` 브랜치 CI에서는 Rust 시험 69개가 통과했음(2026-12-24 실행).

## 사이트 50곳을 재 본 결과

영어·한국어로 된 공개 개발 문서, 프레임워크, AI 연구소 사이트 50곳을 한꺼번에 돌려 봤고 결과는 2026-12-01에 커밋했음([보고서](bench/h1_report.md), [원본 JSON](bench/h1_results.json)).

- 48곳이 응답했음. `robots.txt`에서 `OAI-SearchBot`이나 `Claude-SearchBot`을 막은 곳은 없었음.
- 48곳 중 2곳이 `G_NON_JS_VISIBILITY`에서 떨어졌음. 그중 한 곳은 카탈로그 페이지였는데 HTML의 91.9%가 스크립트여서 읽을 수 있는 글이 2.2 KB쯤밖에 안 남았음.
- 48곳 중 36곳은 JSON-LD가 아예 없었음. 22곳은 제대로 된 `/llms.txt`를 두고 있었고, 한 곳은 그 주소에서 HTML 페이지를 돌려줬는데 `boteye`는 이런 경우도 짚어 줌.
- 통과했다고 가벼운 페이지는 아님. `docs.stripe.com/api`는 읽을 글 8.9 KB를 보여 주려고 HTML 1,399 KB를 보냈음.

한 사이트를 고치기 전과 후로 잰 기록과 항목별 메모는 [docs/measurements.md](docs/measurements.md)에 있음.

## 시작하기

Rust 2024 에디션을 빌드할 수 있는 Rust(1.85 이상)가 있어야 함. `--render-chrome`을 쓰려면 Chrome, Chromium, Edge 중 하나가 내 PC에 깔려 있어야 함.

```bash
cargo install --git https://github.com/wndi1130-dot/boteye boteye-cli
```

공개된 페이지를 직접 보면서, 꼭 들어가야 할 문구가 원본 HTML에 있는지 확인하는 법:

```bash
boteye xray https://example.com --render-chrome --expect "Key Fact 2026"
```

정적 빌드 결과를 CI에서 검사하고, 코드 스캐닝에 올릴 SARIF 2.1.0 보고서를 쓰는 법:

```bash
boteye check ./dist --format sarif --out boteye.sarif
```

저장소에 들어 있는 GitHub Action으로 돌려도 됨:

```yaml
- uses: wndi1130-dot/boteye/action@main
  with:
    target: ./dist
    expect: |
      Key Product Fact 2026
    min-bvr: "0.85"
    sarif-out: boteye.sarif
```

`boteye mcp`는 stdio MCP 서버를 띄우고 `boteye_xray`, `boteye_check` 두 도구를 내줌. `boteye batch`는 URL 목록을 한 번에 훑고, `boteye registry`는 크롤러 목록을 찍어 줌. 전체 명령과 에이전트 스킬 설치 방법은 [docs/usage.md](docs/usage.md)에 있음.

## 돌아가는 방식

```mermaid
flowchart LR
  T[URL, 파일, ./dist] --> F[원본 HTML 받기]
  F --> S[스트리밍으로 거르기]
  R[robots.txt, 크롤러 목록] --> G[게이트]
  S --> G
  C[Chrome으로 그린 DOM, 선택] --> G
  G --> O[텍스트, JSON, SARIF]
```

`boteye`는 자기 User-Agent로 페이지를 받아 오고 다른 봇인 척하지 않음. 그다음 크롤러 목록에 있는 봇마다 `robots.txt` 규칙을 맞춰 봄. 파싱과 게이트 코드는 `crates/boteye-core`에 있는데 네트워크나 파일 I/O를 전혀 안 하고 `unsafe`도 막아 뒀음. 페이지를 받아 오는 코드는 `crates/boteye-net`에 따로 있고, 받는 크기와 리디렉션 횟수에 상한을 뒀음.

## 못 하는 것

- `--render-chrome` 없이는 BVR이 안 나옴. 그때 가시성 게이트는 스크립트 비중과 읽을 수 있는 글의 양만 봄.
- 크롤러가 무엇을 읽을 수 있는지까지만 봄. AI 검색 엔진이 실제로 나를 인용하는지는 재지 않음.
- 페이지마다 압축을 푼 HTML을 2 MiB까지만 읽고, 리디렉션은 5번째에서 멈춤.
- 사설 주소와 루프백 주소는 `--allow-local`을 줘야 검사함. 봇 User-Agent를 직접 정해서 찔러 보려면 `--i-own-this-domain`도 같이 줘야 함.
- 크롤러 항목은 2026-12-01에 확인했고 90일이 지나면 오래된 것으로 봄. 기준 날짜는 고정값인데 `--ref-date`로 바꿀 수 있음.
- `llms.txt`는 결과에 적기만 하고 판정에는 넣지 않음.
- GitHub Action은 돌 때마다 `boteye`를 소스에서 새로 빌드함. CI는 Ubuntu에서만 돌리고 있음.

## 더 보기

`docs/` 문서는 영어로만 있음.

- [docs/usage.md](docs/usage.md)에는 전체 명령, Claude Code·Antigravity·Codex용 에이전트 스킬, Action 쓰는 법이 있음.
- [docs/measurements.md](docs/measurements.md)에는 고치기 전후 측정과 사이트 50곳 벤치마크 메모가 있음.
- [docs/design.md](docs/design.md)에는 프롬프트로 GEO 점수를 매기는 방식과 비교한 글, 안전 설계, 앞으로 할 일이 있음.
- [registry/crawlers.toml](registry/crawlers.toml)에는 크롤러 이름, 분류, 출처 링크가 있음.

## 라이선스

MIT 라이선스임. 원문은 [LICENSE](LICENSE)에 있음.

<sub>[귀제비](https://wndi1130-dot.github.io/)가 만들었음</sub>
