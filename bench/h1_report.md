# boteye H1 Empirical Benchmark — State of the Agentic Web

- **Total URLs**: 50
- **Fetched OK**: 48 (Errors: 2)
- **RLVR Gate Fail**: 2 / 48 (4.2%)
- **CSR Empty Shell / >85% Script**: 1 (2.1%)
- **Search/Retrieval Bots Blocked in robots.txt**: 0 (0.0%)
- **Cloudflare Managed robots.txt Detected**: 1
- **Missing JSON-LD (`0` blocks)**: 36 (75.0%)
- **Valid `/llms.txt` Present**: 22 (SPA HTML False-Positives: 1)

| URL | HTTP | Verdict | Raw KB | Script % | Visible KB | BVR | Facts | Search Blocked | JSON-LD | llms.txt | Failed Gates |
|---|---:|:---:|---:|---:|---:|---:|---:|---:|---:|---|---|
| https://ai.google.dev/gemini-api/docs | 200 | FAIL | 82.2 | 30.9% | 0.0 | - | 0 | 0 | 0 | present (text/plain; charset=utf-8) | G_NON_JS_VISIBILITY |
| https://angular.dev/overview | 200 | PASS | 289.4 | 33.6% | 7.3 | - | 21 | 0 | 0 | spa_html_fallback_false_positive (200 text/html is NOT valid llms.txt) | - |
| https://contentsignals.org/ | ERR | ERR | - | - | - | - | - | - | - | - | HTTP request failed: error sending request for url (https://contentsignals.org/) |
| https://d2.naver.com/home | 200 | PASS | 93.6 | 63.0% | 13.3 | - | 19 | 0 | 0 | absent (404) | - |
| https://developer.mozilla.org/ko/docs/Web/HTTP | 200 | PASS | 235.3 | 0.1% | 5.2 | - | 24 | 0 | 0 | absent (404) | - |
| https://developers.cloudflare.com/fundamentals/reference/markdown-for-agents/ | 200 | PASS | 199.2 | 8.2% | 18.4 | - | 131 | 0 | 1 | present (text/plain; charset=utf-8) | - |
| https://doc.rust-lang.org/book/ | 200 | PASS | 22.0 | 10.8% | 1.1 | - | 9 | 0 | 0 | absent (404) | - |
| https://docs.anthropic.com/en/docs/welcome | 200 | PASS | 450.7 | 63.0% | 3.2 | - | 3 | 0 | 0 | present (text/plain; charset=utf-8) | - |
| https://docs.astro.build/en/getting-started/ | 200 | PASS | 146.7 | 4.2% | 1.4 | - | 6 | 0 | 0 | absent (404) | - |
| https://docs.cursor.com/ | 200 | PASS | 285.5 | 39.5% | 1.5 | - | 3 | 0 | 2 | present (text/plain; charset=utf-8) | - |
| https://docs.docker.com/get-started/ | 200 | PASS | 34.1 | 25.6% | 3.4 | - | 4 | 0 | 1 | present (text/markdown) | - |
| https://docs.github.com/en | 200 | PASS | 55.3 | 41.9% | 1.2 | - | 4 | 0 | 0 | present (text/markdown; charset=utf-8) | - |
| https://docs.mistral.ai/ | 200 | PASS | 646.3 | 34.9% | 15.8 | - | 10 | 0 | 0 | present (text/plain; charset=UTF-8) | - |
| https://docs.netlify.com/ | 200 | PASS | 212.1 | 7.9% | 3.1 | - | 11 | 0 | 0 | present (text/plain; charset=UTF-8) | - |
| https://docs.perplexity.ai/ | 200 | PASS | 310.6 | 6.8% | 1.4 | - | 1 | 0 | 1 | present (text/plain; charset=utf-8) | - |
| https://docs.python.org/3/ | 200 | PASS | 19.2 | 0.0% | 1.9 | - | 10 | 0 | 0 | absent (404) | - |
| https://docs.rs/lol_html/latest/lol_html/ | 200 | PASS | 73.5 | 73.3% | 3.5 | - | 9 | 0 | 0 | absent (404) | - |
| https://docs.stripe.com/api | 200 | PASS | 1399.0 | 72.2% | 8.9 | - | 134 | 0 | 0 | present (text/markdown; charset=utf-8) | - |
| https://docusaurus.io/docs | 200 | PASS | 49.3 | 2.2% | 10.6 | - | 35 | 0 | 1 | absent (404) | - |
| https://engineering.linecorp.com/ko/blog | 200 | PASS | 42.5 | 8.9% | 11.9 | - | 14 | 0 | 0 | absent (404) | - |
| https://fastht.ml/ | 200 | PASS | 72.7 | 3.0% | 7.5 | - | 38 | 0 | 0 | absent (404) | - |
| https://fly.io/docs/ | 200 | PASS | 293.2 | 6.4% | 1.2 | - | 6 | 0 | 0 | present (text/plain; charset=utf-8) | - |
| https://go.dev/doc/ | 200 | PASS | 46.8 | 1.5% | 10.5 | - | 18 | 0 | 0 | absent (404) | - |
| https://huggingface.co/docs | 200 | PASS | 142.2 | 2.0% | 2.7 | - | 4 | 0 | 0 | absent (404) | - |
| https://kubernetes.io/docs/home/ | 200 | PASS | 491.2 | 0.2% | 2.1 | - | 38 | 0 | 1 | absent (404) | - |
| https://llmstxt.org/ | 200 | PASS | 56.1 | 36.0% | 12.1 | - | 68 | 0 | 0 | present (text/plain; charset=utf-8) | - |
| https://mintlify.com/docs/quickstart | 200 | PASS | 289.7 | 6.2% | 4.3 | - | 18 | 0 | 2 | present (text/plain; charset=utf-8) | - |
| https://modelcontextprotocol.io/introduction | 200 | PASS | 159.9 | 13.2% | 2.6 | - | 7 | 0 | 2 | present (text/plain; charset=utf-8) | - |
| https://nextjs.org/docs | 200 | PASS | 434.0 | 73.2% | 2.8 | - | 11 | 0 | 1 | present (text/plain; charset=utf-8) | - |
| https://pytorch.kr/ | 200 | PASS | 37.0 | 11.0% | 4.7 | - | 24 | 0 | 0 | absent (404) | - |
| https://react.dev/learn | 200 | PASS | 239.8 | 14.6% | 12.4 | - | 72 | 0 | 0 | present (text/plain; charset=utf-8) | - |
| https://redis.io/docs/latest/ | 200 | PASS | 118.8 | 18.5% | 2.7 | - | 12 | 0 | 0 | present (text/plain; charset=utf-8) | - |
| https://remix.run/docs/en/main | 200 | PASS | 188.1 | 16.5% | 1.3 | - | 11 | 0 | 0 | absent (404) | - |
| https://supabase.com/docs | 200 | PASS | 283.0 | 38.5% | 3.0 | - | 17 | 0 | 0 | present (text/plain; charset=utf-8) | - |
| https://svelte.dev/docs/svelte/overview | 200 | PASS | 82.6 | 58.8% | 1.2 | - | 4 | 0 | 0 | present (text/plain; charset=utf-8) | - |
| https://tailwindcss.com/docs/installation/using-vite | 200 | PASS | 322.0 | 50.7% | 2.2 | - | 20 | 0 | 0 | absent (404) | - |
| https://tech.kakao.com/ | 200 | PASS | 58.9 | 12.1% | 2.3 | - | 3 | 0 | 1 | absent (404) | - |
| https://techblog.woowahan.com/ | 200 | PASS | 61.7 | 14.1% | 3.4 | - | 19 | 0 | 1 | absent (404) | - |
| https://tokio.rs/tokio/tutorial | 200 | PASS | 26.2 | 36.7% | 4.7 | - | 12 | 0 | 0 | absent (404) | - |
| https://toss.tech/ | 200 | PASS | 303.2 | 69.7% | 2.1 | - | 5 | 0 | 0 | absent (404) | - |
| https://vercel.com/docs | 200 | PASS | 892.5 | 70.0% | 6.6 | - | 8 | 0 | 2 | present (text/plain; charset=utf-8) | - |
| https://vitepress.dev/guide/what-is-vitepress | 200 | PASS | 30.0 | 1.0% | 4.6 | - | 19 | 0 | 0 | present (text/plain; charset=UTF-8) | - |
| https://vuejs.org/guide/introduction.html | 200 | PASS | 111.7 | 16.9% | 9.2 | - | 22 | 0 | 0 | present (text/plain; charset=UTF-8) | - |
| https://wndi1130-dot.github.io/blog/ | 200 | PASS | 3.6 | 0.0% | 1.2 | - | 0 | 0 | 0 | absent (404) | - |
| https://wndi1130-dot.github.io/univ-ai-models-atlas/ | 200 | FAIL | 269.3 | 91.9% | 2.2 | - | 8 | 0 | 0 | absent (404) | G_NON_JS_VISIBILITY |
| https://www.postgresql.org/docs/current/ | ERR | ERR | - | - | - | - | - | - | - | - | HTTP request failed: error sending request for url (https://www.postgresql.org/docs/current/) |
| https://www.rust-lang.org/ | 200 | PASS | 18.2 | 0.2% | 2.7 | - | 6 | 0 | 0 | absent (404) | - |
| https://www.sqlite.org/docs.html | 200 | PASS | 33.7 | 6.2% | 17.1 | - | 19 | 0 | 0 | absent (404) | - |
| https://www.typescriptlang.org/docs/ | 200 | PASS | 169.6 | 2.7% | 2.4 | - | 3 | 0 | 0 | absent (404) | - |
| https://ziglang.org/documentation/master/ | 200 | PASS | 977.4 | 0.0% | 410.2 | - | 1209 | 0 | 0 | absent (404) | - |
