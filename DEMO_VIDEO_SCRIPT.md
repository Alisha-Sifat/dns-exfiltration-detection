# Demo Video Script

Target length: **6–8 minutes**. The goal (from the handout) is that someone who
has never seen the project understands what it does and how to run it. Speak in
plain language. Record your screen for the code and the live demo.

Suggested roles: one person narrates parts 1–3 and 6–7, the other drives the
screen for parts 4–5. Both should be able to answer questions in the viva.

---

## Part 1 — The problem (about 1 minute)

> "Every time a computer visits a website, it asks a DNS server 'what is the
> address of this name?'. Networks almost never block DNS, so attackers abuse
> it: malware hides stolen data inside the website name of a DNS request, like
> `secret-data-here.attacker.com`. The attacker's own DNS server receives the
> data, and it slips straight through the firewall.
>
> Fast versions of this are easy to catch. The hard case, which we focus on, is
> **low and slow**: the attacker sends just a few requests per minute, each
> carrying only a few characters. Every request looks normal, so existing
> detectors miss it."

Show a simple slide: a laptop → DNS request with encoded data → attacker's server.

## Part 2 — The existing approach and its limitation (about 1 minute)

> "The detector we compare against is the one published with our dataset. It
> looks at each DNS request on its own, and only checks behavior over time when
> 40% of a batch of 100 requests already looks suspicious.
>
> That is the weakness. A slow attacker sends only a handful of requests among
> thousands of normal ones, so that 40% is never reached, and the time-based
> check never runs. The attack goes undetected."

Show the detection figure (`final_fig1_detection_vs_speed.png`): point to how the
existing methods drop to zero as the attack slows down.

## Part 3 — Our proposed improvement (about 1 minute)

> "We change *what the detector watches*. Instead of judging one request at a
> time, our detector keeps a running record for each computer and each domain.
> Over sliding time windows it counts how many *different* subdomains go to one
> domain, how many characters are hidden in them, and how regular the timing is.
>
> Even when each request looks normal, data theft builds a pattern: hundreds of
> different subdomains to one domain, a steady stream of hidden characters. Our
> detector alerts once it sees a sustained pattern — at least five different
> subdomains to one domain — not on a single odd-looking request. That is why it
> catches slow attacks without crying wolf on normal traffic."

## Part 4 — Code explanation (about 1.5 minutes)

Open these files and explain the main idea of each (do **not** read every line):

- `src/extract_queries.py` — **Input.** "This reads the raw network capture and
  pulls out every DNS request, even the cut-off ones that standard tools drop."
- `src/detector.py` — **Main algorithm and our modification.** Show
  `BehaviorTracker` (the per-client, per-domain time windows) and
  `ProposedDetector.process` (the alert decision with the five-subdomain rule).
  "This is our contribution: the behavioral tracking over time."
- `src/experiments.py` — **Processing.** "This runs all four detectors on the
  same traffic and records who caught what."
- `results/` — **Output.** The figures and the results files.

## Part 5 — Step-by-step execution (about 1.5 minutes)

Show the live demo running (see `demo/README.md`). Narrate the flow
**Setup → Run → Input → Processing → Output**:

1. **Setup:** "Three terminals, all on one laptop. Nothing leaves the machine."
2. **Run:** start `monitor.py`, then `background.py`, then `attacker.py` with
   `--chunk 8 --interval 30` (slow and small).
3. **Input:** "The attacker is quietly stealing a file through DNS; normal
   browsing traffic is playing in the background."
4. **Processing:** point to the monitor's status line.
5. **Output:** "The existing method raises **no** alert. Our detector raises an
   alert naming the computer, the domain, and how many different subdomains it
   saw. And here — the attacker's server has rebuilt the whole stolen file."

## Part 6 — Results (about 1 minute)

Show the figures and state what they mean, in plain words:

- **Detection vs. speed:** "Existing methods miss slow, small attacks; ours
  catches 100%."
- **False alarms:** "A simpler fix — retraining the old detector — catches the
  attack but raises 13 false alarms an hour on realistic traffic. Ours raises
  none."
- **Time to detection:** "Slower attacks take a little longer to catch, up to
  about 20 minutes, but all are caught."

## Part 7 — Final comparison (about 30 seconds)

> "To sum up: the existing methods keep false alarms low but miss the attack. The
> naive fix catches the attack but floods the administrator with false alarms.
> Our behavioral detector is the only one that does both — it catches every
> low-and-slow attack and raises no false alarms on realistic traffic. The
> improvement comes from watching each computer's behavior over time instead of
> judging one request at a time."

End on the comparison table from the report (Section 8).
