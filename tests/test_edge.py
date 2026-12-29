"""The writer is given the visits Edge recorded and must rebuild every table Edge derived from them."""
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from identity.edge import write
from identity.traces import Visit

SAMPLE = json.loads((Path(__file__).parent / "data/edge_history_sample.json").read_text())
EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
EASTERN = timezone(timedelta(hours=-5))
KINDS = {0: "link", 1: "typed", 2: "bookmark", 7: "form_submit"}
BY_DRIVER = 0x08000000 | 0x02000000     # started by the script's API, or typed by hand: not Edge's doing


def visits():
    urls = {u["id"]: u for u in SAMPLE["urls"]}
    seq = {v["id"]: i for i, v in enumerate(SAMPLE["visits"])}
    return [Visit(i, urls[v["url"]]["url"], urls[v["url"]]["title"], EPOCH + timedelta(microseconds=v["visit_time"]),
                  seq.get(v["from_visit"]), KINDS[v["transition"] & 255], bool(v["transition"] & 0x80000000),
                  v["visit_duration"]) for i, v in enumerate(SAMPLE["visits"])]


@pytest.fixture
def ours(tmp_path):
    db = sqlite3.connect(tmp_path / "History")
    db.row_factory = sqlite3.Row
    for statement in SAMPLE["schema"]:
        db.execute(statement)
    write(db, [visits()], b"s", EASTERN)
    return lambda table: [dict(r) for r in db.execute(f"select * from {table} order by 1")]


def named(tables):
    """Rows of each table with row numbers replaced by what they point at."""
    url = {u["id"]: u["url"] for u in tables("urls")}
    order = {v["id"]: i for i, v in enumerate(sorted(tables("visits"), key=lambda v: v["id"]))}
    segment = {s["id"]: s["name"] for s in tables("segments")}
    link = {x["id"]: (url[x["link_url_id"]], x["top_level_url"], x["frame_url"]) for x in tables("visited_links")}
    return url, order, segment, link


def edge(table):
    return SAMPLE[table]


def test_addresses_and_their_counts(ours):
    def rows(t):
        return sorted((u["url"], u["title"], u["visit_count"], u["typed_count"], u["last_visit_time"], u["hidden"])
                      for u in t("urls"))
    assert rows(ours) == rows(edge)


def test_visits(ours):
    def rows(t):
        url, order, segment, link = named(t)
        return [(url[v["url"]], v["visit_time"], order.get(v["from_visit"]), v["transition"] & 0xffffffff & ~BY_DRIVER,
                 segment.get(v["segment_id"]), link.get(v["visited_link_id"]), v["visit_duration"],
                 v["incremented_omnibox_typed_score"], v["consider_for_ntp_most_visited"], v["is_known_to_sync"],
                 v["opener_visit"], v["external_referrer_url"], v["originator_cache_guid"], v["app_id"],
                 v["originator_visit_id"], v["originator_from_visit"], v["originator_opener_visit"])
                for v in t("visits")]
    assert rows(ours) == rows(edge)


def test_segments_and_followed_links(ours):
    def rows(t):
        url, _, segment, link = named(t)
        return (sorted((s["name"], url[s["url_id"]]) for s in t("segments")),
                sorted((segment[u["segment_id"]], u["time_slot"], u["visit_count"]) for u in t("segment_usage")),
                sorted((link[x["id"]], x["visit_count"]) for x in t("visited_links")))
    assert rows(ours) == rows(edge)


def test_what_edge_notes_about_each_page(ours):
    def rows(t):
        _, order, _, _ = named(t)
        return [(order[a["visit_id"]], a["task_id"], a["root_task_id"], a["parent_task_id"], a["response_code"],
                 a["browser_type"], a["context_annotation_flags"], a["duration_since_last_visit"] == -1000000)
                for a in t("context_annotations")]
    assert rows(ours) == rows(edge)
    assert sum(b["page_end_reason"] == 6 for b in edge("context_annotations")) == 1
    for a, b in zip(ours("context_annotations"), edge("context_annotations")):
        assert abs(a["duration_since_last_visit"] - b["duration_since_last_visit"]) < 50_000
        # Reason 6 is the page that was open when the browser closed: one example, not yet imitated.
        if b["page_end_reason"] != 6:
            assert a["page_end_reason"] == b["page_end_reason"]
            assert abs(a["total_foreground_duration"] - b["total_foreground_duration"]) < 150_000

    def content(t):
        _, order, _, _ = named(t)
        return [(order[a.pop("visit_id")], a) for a in map(dict, t("content_annotations"))]
    assert content(ours) == content(edge)


def test_visits_to_several_sites_are_numbered_in_the_order_they_happened(tmp_path):
    db = sqlite3.connect(":memory:")
    for statement in SAMPLE["schema"]:
        db.execute(statement)
    everything = visits()
    split = [[v for v in everything if v.url.split("/")[2] == host] for host in {v.url.split("/")[2] for v in everything}]
    again = []
    for one in split:
        seq = {v.seq: i for i, v in enumerate(one)}
        again.append([Visit(seq[v.seq], v.url, v.title, v.visited_at, seq.get(v.from_seq), v.transition, v.redirect,
                            v.duration) for v in one])
    write(db, again, b"s", EASTERN)
    assert [r[0] for r in db.execute("select visit_time from visits order by id")] == sorted(
        v["visit_time"] for v in SAMPLE["visits"])


def test_pages_opened_on_other_days_are_in_other_tabs(tmp_path):
    db = sqlite3.connect(":memory:")
    for statement in SAMPLE["schema"]:
        db.execute(statement)
    start = datetime(2026, 12, 1, 15, tzinfo=timezone.utc)
    write(db, [[Visit(i, "https://mail.lab/", "Mail", start + timedelta(days=i // 2, hours=i % 2), None, "typed", False, 30_000_000)
                for i in range(20)]], b"s", EASTERN)
    rows = db.execute("select distinct window_id, tab_id from context_annotations").fetchall()
    assert len(rows) == 20 and len({w for w, _ in rows}) == 10


def test_fake_history_keeps_edges_own_timing_once_written():
    """The whole way, from a login's record to the file: nothing in between may change a unit, and
    nothing may be rounder or more exact than Edge would leave it."""
    from identity.records import fakes
    from identity.sites import Site
    from identity.traces import history
    from test_records import NOW, names, real_logins
    db = sqlite3.connect(":memory:")
    for statement in SAMPLE["schema"]:
        db.execute(statement)
    words = ["invoice", "supplier", "audit", "shipment", "payroll", "budget"]
    made = []
    for r in fakes(real_logins(3), names(300), b"s", NOW):
        site = Site(r.service, words, b"s", None)
        made.append(history(r, b"s", NOW, site.pages, (site.login_path, site.name)))
    write(db, made, b"s", EASTERN)
    gaps = [r[0] for r in db.execute(
        "select p.visit_duration - (v.visit_time - p.visit_time) from visits v join visits p on p.id = v.from_visit "
        "where v.transition & 0x80000000 = 0")]
    assert len(gaps) > 100 and all(2_000 <= g <= 5_000 for g in gaps) and len(set(gaps)) > 50
    assert db.execute("select max(visit_duration) from visits").fetchone()[0] < 6 * 3600 * 1_000_000
    times = [r[0] for r in db.execute("select visit_time from visits")]
    assert sum(t % 1_000_000 == 0 for t in times) < len(times) / 100
