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
