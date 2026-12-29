"""Writes visits into an Edge history file the way Edge would, with every table Edge derives from them.
The rules are Edge 145's, read off a file it wrote (tests/data/edge_history_sample.json)."""
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from world.seed import stream

EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
KINDS = {"link": 0, "typed": 1, "bookmark": 2, "form_submit": 7}
ADDRESS_BAR, CHAIN_START, CHAIN_END, SERVER_REDIRECT = 0x02000000, 0x10000000, 0x20000000, 0x80000000
NEVER = -1_000_000          # Edge's "no earlier visit"
SECOND = 1_000_000
TAB_HOLDS = 50              # pages a tab remembers; past that Edge loses track of what led to a page
SAME_TAB = 60 * SECOND      # someone who goes on this soon goes on in the same tab


def _micros(moment):
    return (moment - EPOCH) // timedelta(microseconds=1)


def _day(moment, zone):
    return _micros(moment.astimezone(zone).replace(hour=0, minute=0, second=0, microsecond=0))


def _signed(number):
    return number - (1 << 32) if number >= 1 << 31 else number


def write(db, histories, secret, zone):
    """db: a connection to a history file that Edge made and that holds no visits yet.
    histories: a list of visits per site. zone: the laptop's time zone."""
    rng = stream(secret, "edge", 0)
    rows = sorted(((v, n) for n, visits in enumerate(histories) for v in visits),
                  key=lambda x: (x[0].visited_at, x[1], x[0].seq))
    number = {(n, v.seq): i for i, (v, n) in enumerate(rows, 1)}
    redirected = {(n, v.from_seq) for v, n in rows if v.redirect}      # visits that led straight on
    urls, segments, usage, links, seen, segment_of, root = {}, {}, {}, {}, {}, {}, {}
    newest = rng.randrange(10**9, 2**31 - 10**8)      # windows and tabs share one rising series of numbers
    tab_of, pages, window, day, busy = {}, {}, 0, None, None
    out = []
    for (v, n), i in zip(rows, range(1, len(rows) + 1)):
        at, before = _micros(v.visited_at), number.get((n, v.from_seq))
        url = urls.setdefault(v.url, {"id": len(urls) + 1, "title": v.title, "visits": 0, "typed": 0, "last": at})
        leads_on, address = (n, v.seq) in redirected, urlsplit(v.url)
        typed = v.transition == "typed" and not v.redirect
        url["visits"] += 1
        url["typed"] += typed
        url["last"] = max(url["last"], at)

        if before is not None:
            tab_of[i] = tab_of[before]
        elif busy is not None and at - busy <= SAME_TAB:
            tab_of[i] = tab_of[i - 1]
        else:
            if _day(v.visited_at, zone) != day:         # the browser is opened once a day
                day = _day(v.visited_at, zone)
                newest += rng.randrange(2, 5000)
                window = newest
            newest += rng.randrange(1, 9)
            tab_of[i] = window, newest
            pages[tab_of[i]] = 1                        # the empty page a tab opens with
        busy = at + v.duration

        # A segment is a place browsing starts from; whatever is reached by links from it counts for it.
        if before is None:
            name = f"http://{address.netloc.removeprefix('www.')}{address.path or '/'}"
            segment = segments.setdefault(name, {"id": len(segments) + 1, "url": url["id"]})["id"]
        else:
            segment = segment_of[before]
        segment_of[i] = segment
        if not v.redirect:
            slot = segment, _day(v.visited_at, zone)
            usage[slot] = usage.get(slot, 0) + 1

        link = 0
        if before is not None and not v.redirect:
            previous = rows[before - 1][0].url
            key = url["id"], previous, f"{address.scheme}://{address.netloc}/"
            found = links.setdefault(key, {"id": len(links) + 1, "count": 0})
            found["count"] += 1
            link = found["id"]

        flags = (KINDS[v.transition] | (0 if v.redirect else CHAIN_START) | (0 if leads_on else CHAIN_END)
                 | (SERVER_REDIRECT if v.redirect else 0) | (ADDRESS_BAR if v.transition == "typed" else 0))
        lasted = v.duration
        out.append((i, url["id"], at, before or 0, "", _signed(flags), 0 if v.redirect else segment, lasted, typed,
                    0, "", 0, 0, 0, 0, 1, link, ""))

        if not leads_on:            # a page that only redirected was never shown
            parent = before if before is not None and not v.redirect else None
            pages[tab_of[i]] += 1
            root[i], led_from = at, -1
            if parent and pages[tab_of[i]] > TAB_HOLDS:
                root[i], led_from = -1, at
            elif parent:
                root[i], led_from = root[parent], _micros(rows[parent - 1][0].visited_at)
            since = at - seen[v.url] if v.url in seen else NEVER
            db.execute("insert into context_annotations values(?,0,?,4,?,1,?,?,?,?,?,200)",
                       (i, since, max(0, lasted + rng.randrange(9_000, 25_000)), *tab_of[i], at, root[i],
                        led_from))
            db.execute("insert into content_annotations values(?,-1,null,'',-1,0,'','','','','','',?,0)",
                       (i, 2 if v.redirect else 1))
        seen[v.url] = at

    marks = ",".join("?" * 18)
    db.executemany(f"insert into visits values({marks})", out)
    db.executemany("insert into urls values(?,?,?,?,?,?,0)",
                   [(u["id"], a, u["title"], u["visits"], u["typed"], u["last"]) for a, u in urls.items()])
    db.executemany("insert into segments values(?,?,?)", [(s["id"], a, s["url"]) for a, s in segments.items()])
    db.executemany("insert into segment_usage values(?,?,?,?)",
                   [(i, s, day, count) for i, ((s, day), count) in enumerate(usage.items(), 1)])
    db.executemany("insert into visited_links values(?,?,?,?,?)",
                   [(x["id"], *key, x["count"]) for key, x in links.items()])
    db.commit()
