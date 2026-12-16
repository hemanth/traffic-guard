# traffic-guard

High-throughput traffic and attack defense gate for incoming web traffic with zero required dependencies, wire-order analysis, and TypeSafe System One acceleration.

```bash
pip install traffic-guard
```

## Quick start

```python
from traffic_guard import trafficguard

decision = await trafficguard(request)

if decision.should_block:
    return Response(status_code=403, content="Forbidden")
```

`trafficguard(request)` inspects headers, wire sequence order, payload entropy, and velocity signals in ~15 µs (steady-state mean). Returns `action`, `should_block`, `should_tarpit`, `risk_score`, and calibrated reasons.

## FastAPI / Starlette middleware

```python
from fastapi import FastAPI
from traffic_guard import TrafficGuardMiddleware

app = FastAPI()

app.add_middleware(
    TrafficGuardMiddleware,
    policy="balanced",
    allow_good_bots=True,
    honeypot_paths=["/__tg_trap"],
    whitelisted_paths=["/healthz"],
)
```

## Advanced defense patterns implemented

1. **Header Order Sequence Analysis**: Real Chromium browsers send `Host` before `User-Agent` and Client Hints (`sec-ch-ua`) in a strict order. Bots forging user-agents in Python/cURL exhibit sequence disorder.
2. **Stateless HMAC Tokens & Velocity Tracking**: Signs a signed `__trafficguard` cookie via HMAC-SHA256 tracking request velocity in 10-second sliding windows with zero database dependency.
3. **Silent Proof-of-Work (PoW) Micro-Challenge**: Serves an inline 1.2 KB HashCash puzzle. Legitimate browsers solve it in 15–30 ms; automated CLI scrapers cannot execute JS.
4. **Tarpitting (Slowdown Defense)**: Configurable artificial latency delay for scrapers to exhaust their concurrency pools.
5. **Canary Honeypot Traps**: Immediate blocking of crawlers that scrape invisible honeypot URLs.

## Empirical benchmark

Evaluated on 25 canonical scenarios (`bench/dataset.json`; 50 warmup calls, 40 passes = 1,000 timed evaluations):

| Metric | In-Tree Zero-Dep Engine (Python) |
|---|---|
| Corpus | 25 canonical scenarios |
| Category Classification | 100.0% |
| Action Accuracy | 100.0% |
| Attack Block Rate (Recall) | 100.0% |
| Human False Positive Rate | 0.0% |
| Good Bot Passthrough Rate | 100.0% |
| Mean Latency | 14.9 µs (0.015 ms) |
| p95 Latency | 19.7 µs |
| External Dependencies | 0 required |

*Note: TypeSafe System One (`jev-latest`) is an optional cloud escalation tier (`typesafe-sdk`) and is not measured in this offline local benchmark.*

## License

MIT © [Hemanth.HM](https://h3manth.com)
