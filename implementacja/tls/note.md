# Implementation Notes

## 1. BPF Verifier Bounds Checks in `tls_dispatch()`

In `src/bpf/tls_core.bpf.c` (`tls_dispatch()`), right after computing the winning slot index inside the winning tier:

```c
idx = (u32)(winning_ticket / weight);
if (idx >= nr)
	idx = nr - 1;
if (idx >= TLS_TIER_CAPACITY)
	return;

pid = tier->pids[idx];
```

### Why mathematically neither check should trigger

Before reaching this code, the boundary walk has already verified:

1. `nr > 0` and `weight > 0`
2. `nr <= TLS_TIER_CAPACITY` (`512`)
3. `winning_ticket < nr * weight`

By integer arithmetic, `0 <= winning_ticket / weight < nr <= TLS_TIER_CAPACITY`, so `idx` is mathematically guaranteed to be a valid index in `[0, nr - 1]`.

### Why both checks are still required

Before the Linux kernel allows `tls.bpf.o` to load and attach, the **eBPF verifier** statically proves that every map/array access (`tier->pids[idx]`) stays within bounds.

1. **`if (idx >= nr) idx = nr - 1;`**
   - Clamps `idx` to the live occupied range `[0, nr - 1]`.
   - Protects against indexing an empty/zeroed slot if `nr` were ever modified concurrently (e.g., during remote work stealing).

2. **`if (idx >= TLS_TIER_CAPACITY) return;`**
   - Required to satisfy the **BPF verifier** at load time.
   - The verifier tracks simple `[min, max]` register bounds, not algebraic relationships across a runtime division instruction (`(a < b * c) => (a / c < b)`).
   - Immediately after `winning_ticket / weight`, the verifier treats `idx` as an unbounded `u32`. Without an explicit comparison against the compile-time array length `TLS_TIER_CAPACITY` (`512`), the verifier rejects `tier->pids[idx]` as a potential out-of-bounds map access and refuses to load the scheduler.

### Runtime cost

Because neither branch is taken in normal execution, the CPU branch predictor predicts both as not-taken (~1–2 cycles total), making the checks effectively free at runtime while keeping the BPF bytecode verifier-safe.

---

## 2. Why `tls_dispatch()` Pops the Winner Instead of Using a `running` Flag

### Idea considered

Instead of removing the winning task from its tier array in `tls_dispatch()` via `tls_tier_remove_at()` and clearing its linkage in `tls_task_ctx`, keep the task parked in its tier array and flip a `running` flag in `tls_task_ctx` (plus a per-tier flag so other paths like batch stealing know a running task is present). If `tls_dispatch()` picked the same task again, it could just keep running it without a pop + re-push.

### Why we decided not to pursue it

1. **Minimal actual savings in common workloads:**
   - **Blocking / sleeping:** A task that sleeps (`!runnable`) still has to be removed from its tier array in `tls_stopping()` so it does not keep holding lottery tickets while asleep. That merely shifts `tls_tier_remove_at()` from `tls_dispatch()` to `tls_stopping()`.
   - **Demotion (Tiers 0 → 1 → 2 → 3 → 4):** Any task exhausting its 10 ms quantum in Tiers 0–3 changes tiers and must be removed from the old tier and pushed into the new one anyway.
   - **Fixed BPF helper cost remains:** Even with a `running` flag, `tls_dispatch()` still has to call `bpf_task_from_pid()`, `tls_task_ctx()`, `scx_bpf_dsq_insert()`, and `bpf_task_release()`.
   - The only case that saves a swap-and-pop + push is a CPU-bound task already at Tier 4 (or preempted mid-slice and re-queued into the same tier on the same CPU) — saving roughly ~100 ns once per 10 ms (~0.001% CPU).

2. **`sched_ext` task ownership and spurious dispatches:**
   - `sched_ext` only allows `scx_bpf_dsq_insert(p, ...)` while the kernel has handed ownership of `p` to the BPF scheduler (via `ops.enqueue`). Dispatching a task that is already executing, migrating, or not currently queued is silently dropped as a spurious dispatch (`SCX_EV_INSERT_NOT_OWNED`), risking an empty `SCX_DSQ_LOCAL` and stalled CPU progress.

3. **Skewed ticket counts and wasted retries:**
   - Keeping a running task in `tiers[]` keeps its tickets in `total_tickets`, distorting the lottery pool for waiting tasks and forcing extra retries if `tls_dispatch()` must skip tasks marked `running`.

4. **Complexity and races in batch stealing (Step 10):**
   - Remote work stealing from Tier 4 / Tier 3 becomes much more error-prone if a running task can live inside those arrays: the thief must check per-tier flags, skip running entries, repair slot indices under a remote spinlock, and avoid racing with the victim CPU's `tls_stopping()`.

### Resulting invariant

The tier arrays hold **only waiting runnable tasks** (`task_ctx->linked == true`). Any task that is running, on a DSQ, sleeping, or being migrated is unlinked (`linked == false`), while `task_ctx->tier` remains preserved for wakeup promotion and demotion.

---

## 3. Benchmarking Methodology: Comparing Against `scx_eevdf` Instead of Native EEVDF

Running a scheduler inside `sched_ext` adds inherent eBPF-boundary overhead that a native kernel C scheduler does not pay — including BPF trampoline calls, `bpf_task_storage_get()` lookups, and `bpf_task_from_pid()` / `bpf_task_release()` for resolving PIDs stored in BPF maps.

Because of this framework overhead, comparing TLSx64 (`sched_ext`) directly against Linux's native kernel EEVDF mixes **algorithmic performance** with **`sched_ext` overhead** and is not an apples-to-apples comparison.

### Evaluation plan

- **Primary algorithmic comparison:** Benchmark **TLSx64 (`sched_ext`)** against **`scx_eevdf`** (EEVDF implemented inside `sched_ext`), so both schedulers run on the exact same `sched_ext` layer and differences reflect the scheduling algorithms themselves.
- **Framework overhead reference (optional):** Compare **`scx_eevdf`** against **native Linux EEVDF** to measure the baseline `sched_ext` tax on the test machine, and use `bpftool prog profile` / `perf` to break down exact cycle counts inside `tls_dispatch()`.
