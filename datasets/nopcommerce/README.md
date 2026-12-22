# nopCommerce labeled search benchmark

This dataset contains 72 distinct read-only requests for the locally hosted
nopCommerce test store. The class label follows how each request was created,
independently of Gateway scores or decisions.

| Label | Scenario | Count |
| --- | --- | ---: |
| benign | Home and catalog navigation | 4 |
| benign | Ordinary product search | 32 |
| anomaly | Synthetic search phrase at least 120 characters long | 12 |
| anomaly | One product word repeated at least 12 times in one search | 12 |
| anomaly | Synthetic 42–52 character alphanumeric token used as search text | 12 |

Both profiles have 18 benign and 18 anomaly samples, interleaved. The runner
reuses profile A in blocks 1 and 2 and profile B in blocks 3 and 4 to compare
the same samples across modes while reversing the mode order. Warmup traffic
is excluded. The synthetic anomaly labels describe this test workload and
do not represent security incidents. The runner calculates recall from
Gateway decisions in MONITOR_ONLY mode, treating MONITOR as positive.

```powershell
node scripts/benchmark/run-nopcommerce-gateway.cjs --labeled
```

An optional output path follows `--labeled`. The runner stores the canonical
dataset SHA-256 and restores the Detection Engine's original mode.
