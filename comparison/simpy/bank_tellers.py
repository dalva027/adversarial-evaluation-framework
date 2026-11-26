"""SimPy on its own: the textbook use case, a queue for a shared resource.

A bank has two tellers. Customers arrive at random, on average one a minute,
queue for the first free teller and are served for 1.6 minutes on average
(both exponential, so this is an M/M/2 queue). The script prints the start of
the event trace, then checks the long-run averages against the Erlang C
formula for the same queue.

"""
import math
import random
import time

import simpy

ARRIVAL_MEAN = 1.0       # minutes between arrivals
SERVICE_MEAN = 1.6       # minutes at the teller
TELLERS = 2
CUSTOMERS = 200_000
TRACE = 3                # customers shown in the trace
SEED = 1


def customer(env, n, tellers, rng, stats):
    arrived = env.now
    trace = n <= TRACE
    with tellers.request() as req:         # join the queue
        if trace:
            print(f"  t={env.now:6.2f}  customer {n} arrives, {len(tellers.queue)} already waiting")
        yield req                          # suspends until a teller is free
        stats["waits"].append(env.now - arrived)
        stats["longest"] = max(stats["longest"], len(tellers.queue))
        service = rng.expovariate(1 / SERVICE_MEAN)
        stats["busy"] += service
        if trace:
            print(f"  t={env.now:6.2f}  customer {n} reaches a teller after {env.now - arrived:.2f} min")
        yield env.timeout(service)
    if trace:
        print(f"  t={env.now:6.2f}  customer {n} leaves")


def arrivals(env, tellers, rng, stats):
    for n in range(1, CUSTOMERS + 1):
        yield env.timeout(rng.expovariate(1 / ARRIVAL_MEAN))
        env.process(customer(env, n, tellers, rng, stats))


def erlang_c(c, a):
    """Probability that an arrival has to wait in an M/M/c queue with offered load a."""
    top = a ** c / math.factorial(c) / (1 - a / c)
    return top / (sum(a ** k / math.factorial(k) for k in range(c)) + top)


def main():
    print(f"SimPy {simpy.__version__} | bank with {TELLERS} tellers | mean gap between customers "
          f"{ARRIVAL_MEAN} min, mean service {SERVICE_MEAN} min")
    print(f"trace of the first {TRACE} customers (simulated minutes):")
    rng = random.Random(SEED)
    stats = {"waits": [], "longest": 0, "busy": 0.0}
    env = simpy.Environment()
    tellers = simpy.Resource(env, capacity=TELLERS)
    env.process(arrivals(env, tellers, rng, stats))
    started = time.perf_counter()
    env.run()
    wall = time.perf_counter() - started

    waits = stats["waits"]
    a = SERVICE_MEAN / ARRIVAL_MEAN                       # offered load in erlangs
    p_wait = erlang_c(TELLERS, a)
    w_theory = p_wait * SERVICE_MEAN / (TELLERS - a)      # mean wait in queue, M/M/c
    print(f"after {len(waits):,} customers ({env.now / 60 / 24:.0f} simulated days, seed {SEED}):")
    print(f"  {'':22}{'simulated':>10}{'Erlang C':>10}")
    print(f"  {'mean wait in queue':22}{sum(waits) / len(waits):>8.2f} m{w_theory:>8.2f} m")
    print(f"  {'customers who waited':22}{sum(w > 0 for w in waits) / len(waits):>10.1%}{p_wait:>10.1%}")
    print(f"  {'tellers busy':22}{stats['busy'] / (TELLERS * env.now):>10.1%}{a / TELLERS:>10.1%}")
    print(f"  longest queue {stats['longest']} customers; {wall:.1f} s of wall-clock time")


if __name__ == "__main__":
    main()
