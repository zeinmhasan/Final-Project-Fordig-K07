from modules.report import specimen

SHA = "a52d2105d680d029f9cc5c9c77f639e47ae520e41ce7294bbad77b8f2931796a"


def test_points_deterministic_and_bounded():
    a, b = specimen.points(SHA), specimen.points(SHA)
    assert a == b and len(a) > 300
    assert a != specimen.points("0" * 64)
    assert all(abs(c) <= 1.2 for p in a for c in p[:3])
    assert all(p[3] in "0123456789abcdef" for p in a)


def test_tag_and_bad_seed_fallback():
    assert specimen.tag(SHA) == "SPC-A52D2105"
    assert specimen.tag("<script>") == specimen.tag(None)  # input aneh tidak pernah masuk ke markup


def test_svg_has_no_script_and_only_hex_glyphs():
    out = specimen.svg("<b>x</b>" + SHA)
    assert out.startswith("<svg") and "<script" not in out and "<b>" not in out


def test_web_timeline_stops_at_finished_utc():
    from datetime import datetime, timezone
    from webapp.friendly import timeline_points

    def ev(ts, source="custody", kind="x"):
        dt = datetime.fromisoformat(ts).replace(tzinfo=timezone.utc)
        return {"dt": dt, "ts": ts, "source": source, "kind": kind, "text": kind}

    ctx = {"finished_utc": "2026-12-15T12:05:00Z",
           "timeline": [ev("2026-12-15T12:00:00", "sandbox", "start"), ev("2026-12-15T12:04:00"),
                        ev("2026-12-15T17:00:00", kind="build_report")]}
    pts = timeline_points(ctx)["points"]
    assert [p["kind"] for p in pts] == ["start", "x"]
