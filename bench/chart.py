#!/usr/bin/env python3
"""The picture of the README about htop during a network that is gone: bench/htop.py ... | bench/chart.py > docs/images/htop-outage.svg

Each mark is one new picture of htop that arrived, in the run where `ssh` took its middle time to come back."""
import json, sys

runs = [json.loads(l) for l in sys.stdin if l.startswith("{")]
runs.sort(key=lambda r: r["outage"]["ssh"]["seconds_until_it_moves"])
case = runs[len(runs) // 2]["outage"]
OUTAGE, LEFT, RIGHT = 20, -25, 25
W, X0, X1 = 860, 78, 836
x = lambda t: X0 + (t - LEFT) / (RIGHT - LEFT) * (X1 - X0)
INK, SOFT, GRID = "#191919", "#666666", "#e7e7e7"
out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} 236" font-family="system-ui, -apple-system, Segoe UI, sans-serif" role="img" aria-labelledby="t d">',
       '<title id="t">htop on the screen while the network is gone for 20 seconds</title>',
       f'<desc id="d">After the network is back, bssh shows a new picture after {case["bssh"]["seconds_until_it_moves"]:.1f} seconds and ssh after {case["ssh"]["seconds_until_it_moves"]:.1f} seconds.</desc>',
       f'<rect width="{W}" height="236" rx="8" fill="#ffffff"/>',
       f'<text x="20" y="30" font-size="16" font-weight="600" fill="{INK}">When does htop move again after 20 seconds without a network?</text>',
       f'<text x="20" y="50" font-size="13" fill="{SOFT}">Each mark is a new picture that arrived. A thick one: those from meanwhile come together</text>',
       f'<rect x="{x(-OUTAGE):.1f}" y="66" width="{x(0) - x(-OUTAGE):.1f}" height="124" fill="#f1f1f1"/>',
       f'<text x="{(x(-OUTAGE) + x(0)) / 2:.1f}" y="84" font-size="13" fill="{SOFT}" text-anchor="middle">no network</text>']
for who, y, colour in (("ssh", 120, "@2"), ("bssh", 172, "@1")):
    out.append(f'<rect x="{X0}" y="{y - 0.5}" width="{X1 - X0}" height="1" fill="{GRID}"/>')
    out.append(f'<text x="20" y="{y + 5}" font-size="14" font-weight="600" fill="{INK}">{who}</text>')
    r = case[who]
    for t in r["pictures_at"]:
        if LEFT <= t <= RIGHT:
            out.append(f'<rect x="{x(t) - 2:.1f}" y="{y - 9}" width="4" height="18" rx="2" fill="{colour}" stroke="#ffffff" stroke-width="0.5"/>')
    at = r["seconds_until_it_moves"]
    side = f'x="{x(at) + 2:.1f}" text-anchor="end"' if at > 8 else f'x="{x(at):.1f}"'
    out.append(f'<text {side} y="{y - 15}" font-size="13" fill="{INK}">{at:.1f} s after the network is back</text>')
for t in range(-20, 26, 5):
    out.append(f'<text x="{x(t):.1f}" y="208" font-size="12" fill="{SOFT}" text-anchor="middle">{t if t <= 0 else f"+{t}"}</text>')
out.append(f'<text x="{x(0):.1f}" y="226" font-size="12" fill="{SOFT}" text-anchor="middle">seconds, counted from when the network is back</text></svg>')
print("\n".join(out).replace("@1", "#257de0").replace("@2", "#f47230"))
