# SPDX-License-Identifier: Apache-2.0
"""One project-to-tier grant model shared by declaration and Root registration."""
from boxmunge.paths import validate_storage_project_name

TIERS = {"observe": 0, "operate": 1}


def registration(projects, default=None, *, role="ui"):
    if not isinstance(projects, dict) or len(projects) > 256:
        raise ValueError("A grant needs a map of at most 256 project tiers or an all default.")
    if default is not None and (not isinstance(default, str) or default not in TIERS):
        raise ValueError("The all default must be observe or operate.")
    for project, tier in projects.items():
        validate_storage_project_name(project)
        if not isinstance(tier, str) or tier not in TIERS:
            raise ValueError("Each project tier must be observe or operate.")
    if role == "assistant" and (default == "operate" or "operate" in projects.values()):
        raise ValueError("Assistant plugins may hold observe only.")
    return {"grant": dict(projects), **({"all": default} if default is not None else {})}


def request(raw, *, role="ui"):
    if raw is None:
        return registration({}, role=role)
    if not isinstance(raw, dict) or not raw or set(raw) - set(TIERS):
        raise ValueError("plugin.grant needs observe or operate project lists, with at most one all.")
    projects, default = {}, None
    for tier, names in raw.items():
        if names == "all":
            if default is not None:
                raise ValueError("Only one grant tier may be all.")
            default = tier
            continue
        if (not isinstance(names, list) or not names or len(names) > 256
                or any(not isinstance(p, str) for p in names) or len(names) != len(set(names))):
            raise ValueError("Each grant tier needs a nonempty unique project list or all.")
        for project in names:
            validate_storage_project_name(project)
            if project in projects:
                raise ValueError(f"Project {project} is listed under both grant tiers.")
            projects[project] = tier
    return registration(projects, default, role=role)


def tier_at(value, project):
    return value["grant"].get(project, value.get("all"))


def intersection(kept, requested):
    """Pointwise minimum on the intersection of the two granted domains."""
    if any(not value["grant"] and value.get("all") is None for value in (kept, requested)):
        return registration({})
    def lower(left, right):
        return min((left, right), key=TIERS.__getitem__) if left is not None and right is not None else None
    default = lower(kept.get("all"), requested.get("all"))
    result = {}
    for project in kept["grant"].keys() | requested["grant"].keys():
        tier = lower(tier_at(kept, project), tier_at(requested, project))
        if tier is not None and tier != default:
            result[project] = tier
    if not result and default is None:
        raise ValueError("The kept grant and this release have no projects in common. Review grants or explicitly --accept-requested-grant.")
    return registration(result, default)


def declaration(value):
    result = {}
    for project, tier in sorted(value["grant"].items()):
        result.setdefault(tier, []).append(project)
    if "all" in value:
        result[value["all"]] = "all"
    return result


def describe(value):
    parts = [f"{name}: {tier}" for name, tier in sorted(value["grant"].items())]
    if "all" in value:
        parts.append(f"all other projects: {value['all']}")
    return "; ".join(parts)
