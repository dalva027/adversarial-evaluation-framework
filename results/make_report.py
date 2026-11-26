"""Bundle the figures in results/figs into one annotated PDF: results/eipsim_figures.pdf.

Run from anywhere:  python results/make_report.py
Each page is drawn with matplotlib (title + text), then the original vector figure
is stamped onto it with pypdf, so figures stay sharp at any zoom.
"""
import copy
import os
import textwrap

from matplotlib import pyplot as plt
from matplotlib.backends.backend_pdf import PdfPages
from pypdf import PdfReader, PdfWriter, Transformation

HERE = os.path.dirname(os.path.abspath(__file__))
FIGS = os.path.join(HERE, "figs")
OUT = os.path.join(HERE, "eipsim_figures.pdf")
OUT_PLAIN = os.path.join(HERE, "eipsim_figures_only.pdf")
TEXT_PDF = os.path.join(HERE, "_text_pages.pdf")

W, H = 8.27, 11.69  # A4 in inches
MARGIN = 0.8
FIG_WIDTH = W - 2 * MARGIN  # inches the figure is scaled to

LEGEND_NOTE = ("Colours in all multi-line plots:  Random = blue solid,  LRU (\"fifo\") = orange dashed,  "
               "Tagged = green dotted,  Segmented (paper's proposal) = red dash-dot.")

# Figures whose lines are not the four policies, so the colour key doesn't apply.
NO_POLICY_LINES = {"fourier.pdf", "syn-allocation_duration_cdf.pdf", "segmented_multipliers.pdf"}

COVER = [
    ("What this is",
     "EIPSim simulates a cloud provider's pool of public IP addresses. Tenants rent and release IPs; when an IP is "
     "released it may still be referenced by the previous tenant's DNS records, firewall rules or webhooks "
     "(\"latent configuration\"). An attacker who repeatedly rents and releases IPs can collect such IPs and receive "
     "traffic meant for someone else. The paper (Pauley et al., NDSS 2025) compares pool allocation policies that try "
     "to prevent this."),
    ("Policies compared",
     "Random: any free IP after a 30-minute cooldown.  LRU/FIFO: the IP that has been free longest.  "
     "Tagged: give a tenant back its own previously used IPs first.  Segmented: match tenants to IPs whose recent "
     "usage looks like the tenant's own holding pattern, so short-lived churners (attackers) only get IPs that other "
     "churners used."),
    ("Terms",
     "Latent config (LC): leftover configuration from a previous owner.  AR / ARmax: pool utilisation (ARmax is the "
     "peak the pool was sized for; ARt is utilisation over time).  Yield: attacker successes per IP it allocates.  "
     "stadv / mtadv: attacker using 1 account / 10,000 accounts.  Poison rate: share of normal tenants' allocations "
     "that receive an IP the attacker previously held."),
    ("How these results were produced",
     "go run ./cmd/figdata -tenants 5000 -out results/figs, then eval/figs.py run from results/. Same experiments and "
     "parameter grids as the paper's eval/ tests, but 5,000 benign tenants instead of 120,000 (pool ~40,000 IPs "
     "instead of ~2M). Attacker: 60 IPs held 10 minutes each, active days 180-210. One random seed. Borg-trace "
     "figures are omitted because the trace is not in the repository (only a Git LFS pointer)."),
    ("Main caveat",
     "The attacker allocates ~8,600 IPs/day, so in a 40k pool it touches most IPs within about a week. Time-series "
     "yields therefore decay faster, and poison rates are higher, than at the paper's scale. The ordering of policies "
     "is the meaningful result; absolute values are inflated. Re-run with -tenants 30000 for closer numbers."),
]

SECTIONS = [
    ("1. Workload: what the simulated normal tenants look like", [
        ("fourier.pdf", "Example daily demand curves",
         "Target instance count over one day for 10 randomly generated tenants (one highlighted).",
         "Each tenant follows its own random daily cycle (a sum of sine waves). Together these make total pool usage "
         "rise and fall once a day, which drives the daily oscillations visible in later time-series plots."),
        ("syn-allocation_duration_cdf.pdf", "How long normal tenants hold an IP",
         "Cumulative distribution (CDF) of allocation durations for benign tenants (log scale, seconds).",
         "Most holds last hours to about a day (1e4-1e5 s); almost none are under 15 minutes. The attacker holds IPs "
         "for 10 minutes, so its behaviour is very different from normal tenants', which Segmented exploits."),
    ]),
    ("2. Harm to normal tenants (no attacker)", [
        ("syn-benign-lc_vs_time.pdf", "Latent-config risk for normal tenants over time",
         "Probability that a benign allocation receives an IP with someone else's leftover config, first 10 days, "
         "at 90% max utilisation. Bottom strip: pool utilisation ARt.",
         "Random and LRU climb to ~20%. Segmented oscillates around ~5% following the daily cycle. Tagged stays "
         "lowest at ~1-2% because tenants mostly get their own IPs back."),
        ("syn-benign-LC_vs_RA.pdf", "Latent-config risk vs. how full the pool runs",
         "Average benign latent-config probability for each maximum utilisation ARmax (0.5-0.97).",
         "All policies get worse as the pool fills. Random/LRU are 13-24% throughout. Tagged and Segmented stay "
         "near zero until ~85-90% full, then rise sharply because there is no spare capacity left to be selective."),
        ("syn-free_duration_cdf_all.pdf", "How long an IP sits free before reuse",
         "CDF of the time an IP stays unallocated between tenants, at ARmax = 0.8 (top) and 0.9 (bottom).",
         "LRU is nearly vertical: every IP waits the same queue time. Random has a wide spread, including quick "
         "reuse. Tagged and Segmented shift reuse later, giving old configuration more time to expire."),
    ]),
    ("3. Harm when an attacker is present (days 180-210)", [
        ("syn-stadv-newLatentConfs_vs_time.pdf", "Single-account attacker: latent-config yield over time",
         "Hourly share of the attacker's allocations that are new IPs carrying leftover config; 1 attacker account.",
         "Against Random/LRU the attacker starts at 10-15% and decays as it exhausts fresh IPs. Against Tagged and "
         "Segmented it gets ~0%: it keeps receiving its own recycled IPs."),
        ("syn-mtadv-newLatentConfs_vs_time.pdf", "10,000-account attacker: latent-config yield over time",
         "Same metric with the attacker rotating across 10,000 accounts.",
         "Using many accounts defeats Tagged, which now leaks almost as much as Random. Segmented stays near zero "
         "early on because the attacker's churn pattern still steers it to churned IPs."),
        ("syn-stadv-newUniques_vs_time.pdf", "Single-account attacker: unique-IP yield over time",
         "Hourly share of the attacker's allocations that are IPs it has never held before; 1 account.",
         "Random/LRU hand out ~100% fresh IPs at first, decaying as the small pool is exhausted. Tagged/Segmented "
         "give essentially zero new IPs to a single account."),
        ("syn-mtadv-newUniques_vs_time.pdf", "10,000-account attacker: unique-IP yield over time",
         "Same metric with 10,000 attacker accounts.",
         "Tagged decays more slowly than Random but still hands out many new IPs. Segmented keeps the attacker "
         "cycling through a small set (~5-20%) with a daily rhythm."),
        ("syn-stadv-newLatentConfs_vs_RA.pdf", "Single-account attacker: latent-config yield vs. utilisation",
         "Overall attacker latent-config yield (days 180-210) for each ARmax; 1 account.",
         "Random/LRU yield 1.3-2.1% and grow with utilisation. Tagged and Segmented are ~0 until the pool is "
         "nearly full (Segmented rises slightly above 93%)."),
        ("syn-mtadv-newLatentConfs_vs_RA.pdf", "10,000-account attacker: latent-config yield vs. utilisation",
         "Same, with 10,000 accounts.",
         "Tagged breaks down above ~75% utilisation, approaching Random by 97%. Segmented holds out until ~92%, "
         "which is the paper's main defensive result."),
        ("syn-stadv-totalUniques_vs_RA.pdf", "Single-account attacker: unique-IP yield vs. utilisation",
         "Share of attacker allocations that were distinct IPs, for each ARmax; 1 account.",
         "Random/LRU let one account see 12-25% new IPs (fewer when the pool is full, since fewer are free). "
         "Tagged/Segmented confine it to ~0%."),
        ("syn-mtadv-totalUniques_vs_RA.pdf", "10,000-account attacker: unique-IP yield vs. utilisation",
         "Same, with 10,000 accounts.",
         "Tagged and Segmented roughly halve exposure at moderate utilisation. Above ~80% Tagged converges to "
         "Random, while Segmented stays lower up to ~93%."),
        ("syn-newLatentConfs_vs_TC.pdf", "Latent-config yield vs. number of attacker accounts",
         "Attacker latent-config yield at 90% utilisation as the number of accounts grows from 1 to 10,000 (log).",
         "Random/LRU are flat at ~2% since accounts don't matter to them. Tagged jumps to ~1.5% once the attacker has "
         "~20-40 accounts. Segmented also rises but plateaus at ~0.5%: 75% below Tagged and 81% below Random at "
         "10,000 accounts."),
        ("syn-totalUniques_vs_TC.pdf", "Unique-IP yield vs. number of attacker accounts",
         "Attacker unique-IP yield at 90% utilisation vs. number of accounts.",
         "Same shape: Random/LRU ~13.7%, Tagged jumps to ~12.4% after ~40 accounts, Segmented plateaus at ~5-6% "
         "(about 60-64% lower)."),
        ("syn-poisonRate_vs_TC.pdf", "Poison rate vs. number of attacker accounts",
         "Share of normal tenants' allocations (after the attack starts) that receive an IP the attacker once held.",
         "The reverse direction of harm: the attacker could have left traps on those IPs. Random/LRU ~83% (inflated "
         "by the small pool), Tagged ~68% with many accounts, Segmented ~25-35%."),
    ]),
    ("4. Tuning the Segmented policy", [
        ("segmented_multipliers.pdf", "Effect of the Segmented cooldown multiplier alpha",
         "Attacker latent-config yield and unique-IP yield (normalised to their maximum) as alpha varies 0.05-5; "
         "10M-account attacker, 95% utilisation.",
         "alpha controls how quickly an IP's usage history fades. Too small and history is forgotten too soon. "
         "Here the best value is ~0.5-0.6, cutting latent-config yield by ~39% relative to the worst setting. "
         "The paper's default is alpha = 1, so the optimum may be scale-dependent."),
    ]),
]


def wrap(text, width=92):
    return "\n".join(textwrap.wrap(text, width))


def text_page(pdf, title, blocks, header=None):
    """Draw a page of text; returns the y (inches from bottom) where free space starts."""
    fig = plt.figure(figsize=(W, H))
    y = H - MARGIN
    if header:
        fig.text(MARGIN / W, y / H, header, fontsize=9, color="0.45", va="top")
        y -= 0.3
    fig.text(MARGIN / W, y / H, title, fontsize=15, weight="bold", va="top")
    y -= 0.45
    for label, body in blocks:
        if label:
            fig.text(MARGIN / W, y / H, label, fontsize=10.5, weight="bold", va="top")
            y -= 0.22
        wrapped = wrap(body)
        fig.text(MARGIN / W, y / H, wrapped, fontsize=10, va="top", linespacing=1.4)
        y -= 0.2 * (wrapped.count("\n") + 1) + 0.18
    pdf.savefig(fig)
    plt.close(fig)
    return y


def main():
    placements = []  # (page index, figure file, top y in inches) for stamping
    with PdfPages(TEXT_PDF) as pdf:
        y = text_page(pdf, "EIPSim reproduction: synthetic-trace figures", COVER,
                      header="Scaled-down reproduction of 'Secure IP Address Allocation at Cloud Scale' (NDSS 2025)")
        placements.append((0, "legend.pdf", y - 0.1))
        page = 1
        for section, figs in SECTIONS:
            for i, (fname, title, shows, result) in enumerate(figs):
                blocks = [("What it shows", shows), ("Key result", result)]
                if fname not in NO_POLICY_LINES:
                    blocks.append((None, LEGEND_NOTE))
                y = text_page(pdf, title, blocks,
                              header=f"{section}   |   file: figs/{fname}")
                placements.append((page, fname, y - 0.1))
                page += 1

    base = PdfReader(TEXT_PDF)
    writer = PdfWriter()
    for idx, p in enumerate(base.pages):
        writer.add_page(p)
    for idx, fname, top in placements:
        src = PdfReader(os.path.join(FIGS, fname)).pages[0]
        fw, fh = float(src.mediabox.width), float(src.mediabox.height)
        max_w = FIG_WIDTH * 72
        max_h = (top - MARGIN) * 72
        scale = min(max_w / fw, max_h / fh)
        if fname == "legend.pdf":
            scale = min(scale, 0.9 * max_w / fw)
        x = (W * 72 - fw * scale) / 2
        y = top * 72 - fh * scale
        writer.pages[idx].merge_transformed_page(
            copy.copy(src), Transformation().scale(scale).translate(x, y))
    writer.add_metadata({"/Title": "EIPSim reproduction figures"})
    with open(OUT, "wb") as f:
        writer.write(f)
    os.remove(TEXT_PDF)
    print(f"wrote {OUT} ({len(writer.pages)} pages)")


def figures_only():
    """Two figures per page, each with just a numbered title; legend on page 1."""
    figs = [(fname, title) for _, items in SECTIONS for fname, title, _, _ in items]
    slot_h = (H - 2 * MARGIN) / 2  # inches per figure slot
    placements = []
    with PdfPages(TEXT_PDF) as pdf:
        for page, start in enumerate(range(0, len(figs), 2)):
            fig = plt.figure(figsize=(W, H))
            top = H - MARGIN
            if page == 0:
                fig.text(0.5, top / H, "EIPSim reproduction: synthetic-trace figures",
                         fontsize=14, weight="bold", ha="center", va="top")
                placements.append((page, "legend.pdf", top - 0.35, 0.35))
                top -= 0.85
            s_h = (top - MARGIN) / 2
            for k, (fname, title) in enumerate(figs[start:start + 2]):
                y = top - k * s_h
                fig.text(0.5, y / H, f"Figure {start + k + 1}. {title}",
                         fontsize=11, weight="bold", ha="center", va="top")
                placements.append((page, fname, y - 0.3, s_h - 0.45))
            pdf.savefig(fig)
            plt.close(fig)

    writer = PdfWriter()
    for p in PdfReader(TEXT_PDF).pages:
        writer.add_page(p)
    for idx, fname, top, max_h_in in placements:
        src = PdfReader(os.path.join(FIGS, fname)).pages[0]
        fw, fh = float(src.mediabox.width), float(src.mediabox.height)
        scale = min(FIG_WIDTH * 72 / fw, max_h_in * 72 / fh)
        x = (W * 72 - fw * scale) / 2
        writer.pages[idx].merge_transformed_page(
            copy.copy(src), Transformation().scale(scale).translate(x, top * 72 - fh * scale))
    writer.add_metadata({"/Title": "EIPSim reproduction figures (figures only)"})
    with open(OUT_PLAIN, "wb") as f:
        writer.write(f)
    os.remove(TEXT_PDF)
    print(f"wrote {OUT_PLAIN} ({len(writer.pages)} pages)")


if __name__ == "__main__":
    main()
    figures_only()
