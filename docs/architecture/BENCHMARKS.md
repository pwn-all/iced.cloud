# Benchmarks

**30 December 2026** · iced.cloud 1.3.3 · Chromium 160

[Compared with other services](#compared-with-other-services) · [Between continents](#between-continents) · [Crypto](#crypto) · [Memory](#memory) · [Method](#method) · [Signaling capacity](CAPACITY.md)

## Compared with other services

Seconds from selecting the file to the saved download. [All runs](services.csv)

**200 KiB**, median of five

| Route | iced.cloud | FilePizza | Send | Wormhole |
| --- | ---: | ---: | ---: | ---: |
| Germany → Brazil | **4.5** | 6.1 | 6.0 | 10.6 |
| Brazil → Germany | **3.0** | 6.6 | 3.1 | 9.7 |
| US → India | **3.3** | 7.9 | 4.7 | 10.5 |
| India → US | **3.0** | 5.9 | 4.0 | 8.6 |
| Germany → Germany | **0.6** | 2.2 | 1.4 | 8.6 |

**100 MiB**, median of three

| Route | iced.cloud | FilePizza | Send | Wormhole |
| --- | ---: | ---: | ---: | ---: |
| Germany → Brazil | **9.3** | over 230 | 70.8 | 36.7 |
| Brazil → Germany | **7.6** | over 230 | 60.9 | 56.9 |
| Germany → Germany | **3.6** | 6.9 | 57.6 | 32.8 |

## Between continents

Seconds from the click on Send to the saved file, median of three. [All runs](routes.csv)

| Route | 200 KiB | 10 MiB | 64 MiB |
| --- | ---: | ---: | ---: |
| Germany → US | 0.14 | 0.50 | 1.66 |
| Germany → India | 0.20 | 0.82 | 3.00 |
| Germany → Brazil | 0.20 | 1.09 | 2.93 |
| US → Germany | 0.16 | 0.70 | 1.52 |
| US → India | 0.24 | 0.95 | 3.14 |
| US → Brazil | 0.26 | 1.18 | 3.11 |
| India → Germany | 0.21 | 0.99 | 2.34 |
| India → US | 0.26 | 0.92 | 3.29 |
| India → Brazil | 0.32 | 1.24 | 3.10 |
| Brazil → Germany | 0.46 | 1.62 | 4.21 |
| Brazil → US | 0.51 | 1.56 | 3.16 |
| Brazil → India | 0.53 | 1.66 | 3.87 |

Round trip to iced.cloud: Germany 4 ms, US 76 ms, India 112 ms, Brazil 204 ms.

## Crypto

Native build, one thread, AMD EPYC 9355P, median of three runs. [All runs](crypto.csv)

| Operation | Median | Range |
| --- | ---: | ---: |
| Hybrid handshake (SPAKE2, X25519, ML-KEM-768) | 0.36 ms | 0.35–0.37 |
| Seal, 64 KiB frames | 788.7 MiB/s | 788.2–823.3 |
| Open, 64 KiB frames | 1,100.5 MiB/s | 1,089.1–1,109.7 |
| Seal and open, 1 GiB stream | 585.8 MiB/s | 581.8–589.0 |
| Lane key derivation | 5.67 µs | 5.54–7.52 |
| Rekey | 8.11 µs | 8.04–8.87 |

```bash
cargo run --locked --release -p iced-crypto --example bench_protocol
```

## Memory

Resident memory on iced.cloud, 77 minutes after the start and after 2.5 GiB of relayed files: `iced-api` 122 MiB, `iced-web` 90 MiB.

## Method

- One server each in Germany, the US, India and Brazil, a second one in Germany. Headless Chromium on Linux, a new browser for every transfer, public networks without added delay. Phones and Safari were not measured.
- One random file per size. Length and SHA-256 of every download were checked.
- **Other services:** the automation runs beside each browser and starts on the loaded page. The link reaches the other browser at once, PIN and approval follow without a human pause. The order of the services rotates. A run ends after 230 s. The distance to the servers of a service is part of its result: iced.cloud is in Germany. Send uploads the whole file before it shows the link, Wormhole can download during the upload, FilePizza connects the browsers directly.
- **Between continents:** the host waits three seconds before the approval, and the pointer reaches the button 0.3 s before the click.

[`compare_services.mjs`](../../scripts/bench/compare_services.mjs) and [`turn_file.mjs`](../../scripts/bench/turn_file.mjs) run the transfers.
