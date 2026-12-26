"""Apply zone checks without changing other stream guard gates."""


def apply_zones(result, card, stage, diff, zone_data, parse_diff, graph, cycles, check_zones):
    files = parse_diff(diff) if diff and stage in ("pre-install", "release") else []
    scope, issues = check_zones(card, stage, *zone_data, files, graph, cycles)
    if scope is None:
        return
    result["zone_scope"] = scope
    for issue in issues:
        target = result["warnings"] if scope["mode"] == "warn" or issue["code"] == "CLEAN_LOC_WARN" else result["errors"]
        target.append(issue)
    result["ok"] = not result["errors"]
