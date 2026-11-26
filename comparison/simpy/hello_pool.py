"""Smallest useful SimPy model of an address pool, using only built-in primitives.

Part 1: a simpy.Store is a FIFO queue, so it behaves as an LRU address pool with
no extra code. Three tenants rent and return addresses from a pool of four.

Part 2: simpy.FilterStore can express "give me a specific address" (what a
Tagged policy needs), but each get() scans the items linearly. The timing shows
why the full model in ippool_sim.py uses its own data structures instead.

Usage:
    pip install simpy
    python hello_pool.py
"""
import time

import simpy


def tenant(env, name, pool, arrive, hold, log):
    yield env.timeout(arrive)
    ip = yield pool.get()                  # blocks if the pool is empty
    log.append(f"t={env.now:>3}s  {name} gets     {ip}")
    yield env.timeout(hold)
    yield pool.put(ip)
    log.append(f"t={env.now:>3}s  {name} releases {ip}")


def part1():
    env = simpy.Environment()
    pool = simpy.Store(env)
    pool.items = [f"10.0.0.{i}" for i in range(1, 5)]
    log = []
    for name, arrive, hold in [("alice", 0, 30), ("bob", 5, 10), ("attacker", 20, 5),
                               ("attacker", 26, 5), ("attacker", 32, 5), ("carol", 40, 20)]:
        env.process(tenant(env, name, pool, arrive, hold, log))
    env.run()
    print("Part 1: simpy.Store as a FIFO (LRU) address pool")
    print("\n".join(log))
    print("free at end, oldest first:", pool.items)


def part2(n=40_000, lookups=200):
    env = simpy.Environment()
    pool = simpy.FilterStore(env)
    pool.items = list(range(n))

    def lookups_proc():
        for i in range(lookups):
            want = n - 1 - i               # near the end of the list: worst case
            ip = yield pool.get(lambda x: x == want)
            yield pool.put(ip)

    env.process(lookups_proc())
    started = time.perf_counter()
    env.run()
    per_get = (time.perf_counter() - started) / lookups
    print(f"\nPart 2: FilterStore with {n:,} addresses: {per_get * 1e3:.2f} ms per filtered get()")
    print(f"        at ~750,000 allocations per run that is about {per_get * 750_000 / 60:.0f} minutes "
          f"of lookups alone")


if __name__ == "__main__":
    part1()
    part2()
