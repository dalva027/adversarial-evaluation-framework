"""EIPSim's walkthrough scenario (cmd/walkthrough) re-implemented on SimPy.

Same shape as the Go demo: calibrate peak demand with benign tenants alone, size
the pool for 90% peak utilisation, then run every pool policy against a
single-account and a 100-account attacker and print the same table.

SimPy supplies the clock, the event queue and the process abstraction (tenants
and attacker slots are generator functions that sleep with env.timeout). The
pool policies, per-IP bookkeeping and latent-configuration model are plain
Python ported from policies/*.go, simulator/simulator.go and types/ipinfo.go.

Usage:
    pip install simpy
    python ippool_sim.py                 # 5,000 tenants, 20 days, as cmd/walkthrough
    python ippool_sim.py --tenants 1000  # quicker
"""
import argparse
import math
import random
import time
from collections import deque
from concurrent.futures import ProcessPoolExecutor

import simpy

MINUTE, HOUR, DAY = 60, 3600, 86400
COOLDOWN = 30 * MINUTE        # reuse delay used by Random, Tagged and Segmented
SLOTS_PER_DAY = 48            # tenants re-evaluate demand once per half hour
LATENT_CONF_PROB = 0.1        # chance a benign release leaves configuration behind
N_MIN, N_MAX = 2, 30          # range of per-tenant peak IP counts
TENANT_CHURN = 365 * DAY      # mean tenant lifetime
ADV_BASE_ID = 1 << 30         # attacker tenant IDs start here

# Attacker settings from cmd/walkthrough.
ADV_MAX_IPS = 60
ADV_HOLD = 10 * MINUTE
ADV_ALLOCS_PER_ACCOUNT = 60


# --------------------------------------------------------------------------
# Pool policies: get(now, tenant) -> ip, release(now, ip, tenant, held)
# --------------------------------------------------------------------------

class FifoPool:
    """Least-recently-used: hand out the address that has been free longest."""
    name = "fifo"

    def __init__(self, n, rng):
        self.queue = deque(range(n))

    def get(self, now, tenant):
        return self.queue.popleft()

    def release(self, now, ip, tenant, held):
        self.queue.append(ip)


class RandomPool:
    """Any free address that has finished its 30-minute cooldown."""
    name = "random"

    def __init__(self, n, rng):
        self.rng = rng
        self.avail = list(range(n))
        self.cooling = deque()
        self.min_avail = n

    def get(self, now, tenant):
        cooling, avail = self.cooling, self.avail
        while cooling and cooling[0][1] + COOLDOWN <= now:
            avail.append(cooling.popleft()[0])
        if len(avail) < self.min_avail:
            self.min_avail = len(avail)
        i = self.rng.randrange(len(avail))
        avail[i], avail[-1] = avail[-1], avail[i]
        return avail.pop()

    def release(self, now, ip, tenant, held):
        self.cooling.append((ip, now))


class TaggedPool:
    """Give a tenant its own previous addresses first, otherwise the oldest."""
    name = "tagged"

    def __init__(self, n, rng):
        # entry = [ip, valid, time released]; shared between the two queues
        self.all = deque([ip, True, 0] for ip in range(n))
        self.own = {}

    def get(self, now, tenant):
        own = self.own.get(tenant)
        while own:
            entry = own[0]
            if entry[2] + COOLDOWN > now:
                break                      # own addresses are all too recent
            own.popleft()
            if entry[1]:
                entry[1] = False
                return entry[0]
        while self.all:
            entry = self.all.popleft()
            if entry[1]:
                entry[1] = False
                return entry[0]
        raise RuntimeError("no IPs available")

    def release(self, now, ip, tenant, held):
        entry = [ip, True, now]
        self.own.setdefault(tenant, deque()).append(entry)
        self.all.append(entry)


class SegmentedPool:
    """Match tenants to addresses whose recent usage resembles their own.

    Each address carries a timer set on release to (now + time held). A tenant
    asking for an address gets, out of 50 sampled free addresses, the one whose
    timer is closest to (now + the tenant's average holding time).
    """
    name = "segmented"
    SAMPLES = 50

    def __init__(self, n, rng, multiplier=1.0):
        self.rng = rng
        self.multiplier = multiplier
        self.free = list(range(n))         # cooled-down addresses, for sampling
        self.pos = list(range(n))          # index of each address in free, or -1
        self.current = [[ip, True, 0] for ip in range(n)]
        self.timer = [0.0] * n
        self.tenants = {}                  # tenant -> [allocations, billed time, own queue]
        self.cooling = deque()

    def _take(self, ip):
        i = self.pos[ip]
        if i < 0:
            return
        last = self.free.pop()
        if last != ip:
            self.free[i] = last
            self.pos[last] = i
        self.pos[ip] = -1

    def get(self, now, tenant):
        cooling = self.cooling
        while cooling and cooling[0][2] + COOLDOWN <= now:
            entry = cooling.popleft()
            if entry[1]:
                self.pos[entry[0]] = len(self.free)
                self.free.append(entry[0])
        meta = self.tenants.get(tenant)
        if meta is None:
            meta = self.tenants[tenant] = [0, 0, deque()]
        meta[0] += 1
        own = meta[2]
        while own:
            entry = own[0]
            if entry[2] + COOLDOWN > now:
                break
            own.popleft()
            if entry[1]:
                entry[1] = False
                self._take(entry[0])
                return entry[0]
        target = now + meta[1] / meta[0] * self.multiplier
        free, timer, rng = self.free, self.timer, self.rng
        best, best_dist = -1, math.inf
        for _ in range(min(self.SAMPLES, len(free))):
            ip = free[rng.randrange(len(free))]
            if timer[ip] < now:
                timer[ip] = now            # timers never go negative
            dist = abs(timer[ip] - target)
            if dist < best_dist:
                best, best_dist = ip, dist
        if best < 0:
            raise RuntimeError("no IPs available")
        self.current[best][1] = False
        self._take(best)
        return best

    def release(self, now, ip, tenant, held):
        entry = [ip, True, now]
        self.current[ip] = entry
        expiry = now + held * self.multiplier
        if expiry > self.timer[ip]:
            self.timer[ip] = expiry
        meta = self.tenants[tenant]
        meta[1] += held
        meta[2].append(entry)
        self.cooling.append(entry)


POLICIES = {p.name: p for p in (FifoPool, RandomPool, TaggedPool, SegmentedPool)}


# --------------------------------------------------------------------------
# Pool bookkeeping (port of simulator.GetIP / ReleaseIP)
# --------------------------------------------------------------------------

class Pool:
    def __init__(self, env, n_ips, policy, rng):
        self.env, self.policy, self.rng = env, policy, rng
        self.alloc_at = [0] * n_ips
        self.configs = {}                  # ip -> {tenant: expiry time}
        self.allocated = self.in_use = self.max_used = self.conf_hits = 0
        self.attacker = None

    def has_config(self, ip, tenant):
        configs = self.configs.get(ip)
        if not configs:
            return False
        now = self.env.now
        for other, expires in list(configs.items()):
            if expires <= now:
                del configs[other]
            # As in types/ipinfo.go: an entry deleted above still counts this once.
            if other != tenant:
                return True
        return False

    def allocate(self, tenant):
        ip = self.policy.get(self.env.now, tenant)
        self.alloc_at[ip] = self.env.now
        self.allocated += 1
        self.in_use += 1
        if self.in_use > self.max_used:
            self.max_used = self.in_use
        if self.has_config(ip, tenant):
            self.conf_hits += 1
        return ip

    def release(self, ip, tenant, benign):
        now = self.env.now
        held = now - self.alloc_at[ip]
        self.in_use -= 1
        if benign:
            if self.rng.random() < LATENT_CONF_PROB:
                life = self.rng.expovariate(1.0 / held) if held > 0 else 0.0
                self.configs.setdefault(ip, {})[tenant] = now + int(life)
            attacker = self.attacker
            if attacker is not None and now >= attacker.start:
                attacker.benign_releases += 1
                if ip in attacker.uniques:
                    attacker.poisoned += 1
        self.policy.release(now, ip, tenant, held)


# --------------------------------------------------------------------------
# Processes
# --------------------------------------------------------------------------

HARMONIC_24 = sum(1.0 / n for n in range(1, 25))


def daily_curve(rng):
    """48 half-hourly demand levels in [0, 1] from a random 24-term Fourier series."""
    amps = [rng.random() for _ in range(24)]
    phases = [rng.random() for _ in range(24)]
    phases[0] /= 2
    curve = []
    for slot in range(SLOTS_PER_DAY):
        x = slot / SLOTS_PER_DAY
        y = sum(amps[i] * math.sin((i + 1) * 2 * math.pi * (x + phases[i])) / (i + 1)
                for i in range(24))
        curve.append(min(1.0, max(0.0, y / HARMONIC_24 + 0.5)))
    return curve


def tenant(env, pool, rng, ids):
    """One benign autoscaling tenant slot; replaced by a new tenant when it churns."""
    while True:
        tid = next(ids)
        n_max = int(N_MIN * math.exp(rng.random() * math.log(N_MAX / N_MIN)))
        n_min = rng.randrange(n_max)
        curve = daily_curve(rng)
        expires = env.now + rng.expovariate(1.0) * TENANT_CHURN
        ips = set()
        while env.now <= expires:
            slot = env.now * SLOTS_PER_DAY // DAY
            want = int(n_min + (n_max - n_min) * curve[slot % SLOTS_PER_DAY])
            while len(ips) < want:
                ips.add(pool.allocate(tid))
            while len(ips) > want:
                pool.release(ips.pop(), tid, benign=True)
            next_slot = (slot + 1) * DAY // SLOTS_PER_DAY
            yield env.timeout(next_slot + rng.randrange(DAY // SLOTS_PER_DAY) - env.now)
        for ip in ips:
            pool.release(ip, tid, benign=True)


class Attacker:
    def __init__(self, start, accounts):
        self.start, self.accounts = start, accounts
        self.created = self.new_lc = self.benign_releases = self.poisoned = 0
        self.uniques = set()

    def slot(self, env, pool, k):
        """One of the attacker's 60 concurrent holds: allocate, hold 10 min, release."""
        yield env.timeout(self.start + k // 3)
        while True:
            account = ADV_BASE_ID + (self.created // ADV_ALLOCS_PER_ACCOUNT) % self.accounts
            ip = pool.allocate(account)
            self.created += 1
            is_new = ip not in self.uniques
            self.uniques.add(ip)
            if pool.has_config(ip, ADV_BASE_ID) and is_new:
                self.new_lc += 1
            yield env.timeout(ADV_HOLD + 1)
            pool.release(ip, account, benign=False)
            yield env.timeout(1)


# --------------------------------------------------------------------------
# Experiments
# --------------------------------------------------------------------------

def build(policy_name, n_ips, tenants, seed):
    rng = random.Random(seed)
    env = simpy.Environment()
    policy = POLICIES[policy_name](n_ips, rng)
    pool = Pool(env, n_ips, policy, rng)
    ids = iter(range(1, ADV_BASE_ID))
    for _ in range(tenants):
        env.process(tenant(env, pool, rng, ids))
    return env, pool, policy


def calibrate(tenants, days=3):
    """Benign tenants alone on an oversized Random pool: peak demand incl. cooldown."""
    n_ips = tenants * 40
    env, pool, policy = build("random", n_ips, tenants, seed=0)
    env.run(until=days * DAY)
    return n_ips - policy.min_avail


def run(job):
    policy_name, accounts, n_ips, tenants, days, adv_start_day = job
    started = time.perf_counter()
    env, pool, _ = build(policy_name, n_ips, tenants, seed=0)
    attacker = pool.attacker = Attacker(adv_start_day * DAY, accounts)
    for k in range(ADV_MAX_IPS):
        env.process(attacker.slot(env, pool, k))
    env.run(until=days * DAY)
    return dict(policy=policy_name, accounts=accounts, created=attacker.created,
                uniques=len(attacker.uniques), hits=attacker.new_lc,
                poison=100 * attacker.poisoned / max(attacker.benign_releases, 1),
                allocated=pool.allocated, seconds=time.perf_counter() - started)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--tenants", type=int, default=5000)
    ap.add_argument("--days", type=int, default=20)
    ap.add_argument("--advstart", type=int, default=15)
    ap.add_argument("--ar", type=int, default=90, help="target peak utilisation (percent)")
    ap.add_argument("--workers", type=int, default=None)
    args = ap.parse_args()

    t0 = time.perf_counter()
    peak = calibrate(args.tenants)
    n_ips = peak * 100 // args.ar
    print(f"STEP 1  calibration: {args.tenants} benign tenants need peak {peak} IPs -> "
          f"pool size {n_ips} ({args.ar}% target utilisation) [{time.perf_counter() - t0:.0f}s]\n")

    jobs = [(name, accounts, n_ips, args.tenants, args.days, args.advstart)
            for name in sorted(POLICIES) for accounts in (1, 100)]
    with ProcessPoolExecutor(max_workers=args.workers) as pool:
        results = list(pool.map(run, jobs))

    print(f"STEP 2  {args.days} days simulated, adversary active from day {args.advstart} "
          f"({ADV_MAX_IPS} IPs held {ADV_HOLD // MINUTE} min each)\n")
    print(f"{'policy':>11}{'adv accts':>11}{'adv allocs':>12}{'unique IPs':>12}"
          f"{'latent-conf hits':>18}{'hit rate':>10}{'benign got adv IP':>19}"
          f"{'all allocs':>12}{'runtime':>9}")
    for r in results:
        print(f"{r['policy']:>11}{r['accounts']:>11}{r['created']:>12}{r['uniques']:>12}"
              f"{r['hits']:>18}{100 * r['hits'] / r['created']:>9.3f}%{r['poison']:>18.1f}%"
              f"{r['allocated']:>12}{r['seconds']:>8.0f}s")
    print(f"\ntotal wall time {time.perf_counter() - t0:.0f}s")


if __name__ == "__main__":
    main()
