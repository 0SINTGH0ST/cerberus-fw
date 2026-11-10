"""Startup banner: the three-headed dog in a # border (Skynet style). Goes to stderr."""
import os
import re
import shutil
import sys
import time

from . import __version__

# Heads and title are plain ASCII. '@' marks the eyes, 'V' the fangs (coloured on terminals).
ART = r"""
  /\_______/\      /\_______/\      /\_______/\
 /  \     /  \    /  \     /  \    /  \     /  \
|  \ \   / /  |  |  \ \   / /  |  |  \ \   / /  |
|   (@)_(@)   |  |   (@)_(@)   |  |   (@)_(@)   |
 \     ^     /    \     ^     /    \     ^     /
  \  /\_/\  /      \  /\_/\  /      \  /\_/\  /
   | |VVV| |        | |VVV| |        | |VVV| |
   |  \_/  |        |  \_/  |        |  \_/  |
    \_____/          \_____/          \_____/
       |                |                |
       \                |                /
        \_______________|_______________/
                        |
                   _____|_____
                  /___________\

   ________________  ____  __________  __  _______
  / ____/ ____/ __ \/ __ )/ ____/ __ \/ / / / ___/
 / /   / __/ / /_/ / __  / __/ / /_/ / / / /\__ \
/ /___/ /___/ _, _/ /_/ / /___/ _, _/ /_/ /___/ /
\____/_____/_/ |_/_____/_____/_/ |_|\____//____/
"""

# Per-head poses. Every variant has the same width, so the border never moves.
EYES = {"sleep": "(-)_(-)", "open": "(@)_(@)", "growl": "(>)_(<)"}
FANGS = {"sleep": "---", "open": "VVV", "growl": "VVV"}
# The dog wakes up head by head, growls twice, then settles with eyes open.
FRAMES = [("sleep",) * 3, ("open", "sleep", "sleep"), ("open", "open", "sleep"), ("open",) * 3,
          ("growl",) * 3, ("open",) * 3, ("growl",) * 3, ("open",) * 3]
FRAME_DELAY = 0.22
TAGLINE = "IP/MAC bans  |  DNS sinkhole  |  country blocks  |  log auto-bans"
CREDIT = "coded by OSINTGH0ST"
INNER = 66  # characters between the "## " and " ##" border pieces


def _pose(art, poses):
    """Swap each head's eyes/fangs for its pose. Heads are the 3 repeats on the eye and fang rows."""
    out = []
    for line in art:
        for old in ("(@)_(@)", "|VVV|"):
            if old in line:
                parts = line.split(old)
                key = EYES if old.startswith("(") else FANGS
                new = [EYES[q] if key is EYES else f"|{FANGS[q]}|" for q in poses]
                line = parts[0] + "".join(n + parts[i + 1] for i, n in enumerate(new))
        out.append(line)
    return out


def build(live, bans=None, poses=("open",) * 3):
    """Return the banner as a list of (kind, padded_text) rows, border included."""
    mode = "LIVE" if live else "DRY-RUN: add --apply to change anything"
    status = f"v{__version__}  |  {mode}" + (f"  |  {bans} bans" if bans is not None else "")
    art = _pose(ART.strip("\n").splitlines(), poses)
    left = (INNER - max(len(l) for l in art)) // 2  # keep the dog's alignment, centre the block
    body = [("art", " " * left + l) for l in art]
    body += [("title", "F I R E W A L L"), ("dim", TAGLINE), ("dim", status), ("blank", ""), ("credit", CREDIT)]
    rows = [("border", "#" * (INNER + 6))]
    rows.append(("blank", ""))
    rows += body
    rows.append(("blank", ""))
    rows.append(("border", "#" * (INNER + 6)))
    out = []
    for kind, text in rows:
        if kind == "border":
            out.append((kind, text))
            continue
        centered = text if kind == "art" else text.center(INNER)
        out.append((kind, "## " + centered.ljust(INNER) + " ##"))
    return out


def render(live, bans=None, color=False, poses=("open",) * 3):
    c = {"red": "\033[32m", "dim": "\033[2;32m", "bold": "\033[1;92m", "eye": "\033[1;97m",
         "fang": "\033[1;97m", "off": "\033[0m"} if color else {k: "" for k in
         ("red", "dim", "bold", "eye", "fang", "off")}
    lines = []
    for kind, text in build(live, bans, poses):
        if kind == "border":
            lines.append(f"{c['red']}{text}{c['off']}")
            continue
        edge_l, mid, edge_r = text[:3], text[3:-3], text[-3:]
        if kind == "art":
            mid = re.sub(r"\(([@\-><])\)", lambda m: f"({c['eye']}{m.group(1)}{c['off']}{c['red']})", mid)
            mid = re.sub(r"\|(VVV|---)\|", lambda m: f"|{c['fang']}{m.group(1)}{c['off']}{c['red']}|", mid)
            mid = f"{c['red']}{mid}{c['off']}"
        elif kind == "title":
            mid = f"{c['bold']}{mid}{c['off']}"
        elif kind == "credit":
            mid = f"{c['bold']}{mid}{c['off']}"
        elif kind == "dim":
            mid = f"{c['dim']}{mid}{c['off']}"
        lines.append(f"{c['red']}{edge_l}{c['off']}{mid}{c['red']}{edge_r}{c['off']}")
    return "\n".join(lines)


def show(live, bans=None, stream=None, force=False):
    """Print the banner. Skipped when stderr isn't a terminal unless force=True."""
    stream = stream or sys.stderr
    if not force and (not stream.isatty() or os.environ.get("CERBERUS_NO_BANNER")):
        return
    color = stream.isatty() and not os.environ.get("NO_COLOR")
    # Animate only the heads (top ~17 rows) so it works even in a short window; the rest prints once.
    head_rows = 2 + ART.strip("\n").splitlines().index("") if "" in ART.strip("\n").splitlines() else 17
    try:
        rows = os.get_terminal_size(stream.fileno()).lines
    except (OSError, ValueError, AttributeError):
        rows = shutil.get_terminal_size((80, 24)).lines
    fits = rows >= head_rows + 2
    if stream.isatty() and fits and not os.environ.get("CERBERUS_NO_ANIM"):
        for n, poses in enumerate(FRAMES):
            lines = render(live, bans, color, poses).splitlines()
            if n:
                print(f"\033[{head_rows}A", end="", file=stream)
            print("\n".join(lines[:head_rows]), file=stream, flush=True)
            time.sleep(FRAME_DELAY)
        print("\n".join(lines[head_rows:]) + "\n", file=stream)
        return
    print(render(live, bans, color) + "\n", file=stream)


def line(live, bans=None, stream=None):
    """One-line header for ordinary commands. The big banner is only for the menu."""
    stream = stream or sys.stderr
    if not stream.isatty() or os.environ.get("CERBERUS_NO_BANNER"):
        return
    color = not os.environ.get("NO_COLOR")
    g, off = ("\033[1;32m", "\033[0m") if color else ("", "")
    mode = "LIVE" if live else "DRY-RUN"
    extra = f"  |  {bans} bans" if bans is not None else ""
    print(f"{g}Cerberus Firewall v{__version__}  |  {mode}{extra}  |  coded by OSINTGH0ST{off}", file=stream)
