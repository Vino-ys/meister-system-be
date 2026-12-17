"""Part C 런타임 DTO/경로를 마스터 OpenAPI에 동기화합니다 (프로젝트 루트 실행)."""

import re
from pathlib import Path

import yaml

from main import app


def sync():
    api = app.openapi()
    selected = {
        p.removeprefix("/api/v2"): ops
        for p, ops in api["paths"].items()
        if p != "/api/v2/notifications/stream-ticket" and p.startswith(("/api/v2/volunteer", "/api/v2/points", "/api/v2/merit/rules", "/api/v2/notifications"))
    }
    reachable = set()

    def collect(node):
        if isinstance(node, list):
            for child in node:
                collect(child)
        elif isinstance(node, dict):
            if "$ref" in node and node["$ref"].startswith("#/components/schemas/"):
                name = node["$ref"].rsplit("/", 1)[-1]
                if name not in reachable:
                    reachable.add(name)
                    collect(api["components"]["schemas"][name])
            for child in node.values():
                collect(child)

    collect(selected)
    names = {n: "PartC" + n.replace("_", "") for n in reachable}

    def convert(node):
        if isinstance(node, list):
            return [convert(x) for x in node]
        if not isinstance(node, dict):
            return node
        node = {k: convert(v) for k, v in node.items()}
        if "$ref" in node:
            n = node["$ref"].rsplit("/", 1)[-1]
            if n in names:
                node["$ref"] = "#/components/schemas/" + names[n]
        if "const" in node:
            node["enum"] = [node.pop("const")]
        if "anyOf" in node and any(x.get("type") == "null" for x in node["anyOf"]):
            variants = [x for x in node.pop("anyOf") if x.get("type") != "null"]
            node["nullable"] = True
            if len(variants) == 1:
                if "$ref" in variants[0]:
                    node["allOf"] = variants
                else:
                    node.update(variants[0])
            else:
                node["anyOf"] = variants
        for bound in ["Minimum", "Maximum"]:
            key = "exclusive" + bound
            if type(node.get(key)) in (int, float):
                node[bound.lower()] = node[key]
                node[key] = True
        return node

    path = Path("docs/openapi_v2.yaml")
    source = path.read_text()

    def dumpblock(data, indent):
        return "".join(
            " " * indent + line + "\n" if line else "\n"
            for line in yaml.safe_dump(data, allow_unicode=True, sort_keys=False, width=110).splitlines()
        )

    for p, ops in selected.items():
        ops = convert(ops)
        for op in ops.values():
            op.pop("operationId", None)
            op["security"] = [{"BearerAuth": []}]
            op["responses"].pop("422", None)
            for status, ref in [
                ("400", "BadRequest"),
                ("401", "Unauthorized"),
                ("403", "Forbidden"),
                ("404", "NotFound"),
                ("409", "OptimisticLockConflict"),
                ("429", "RateLimitExceeded"),
                ("503", "ServiceUnavailable"),
            ]:
                op["responses"][status] = {"$ref": "#/components/responses/" + ref}
        old = p
        if not re.search(r"^  " + re.escape(p) + r":$", source, re.MULTILINE):
            old = p.replace("{rule_id}", "{id}")
        pattern = re.compile(r"^  " + re.escape(old) + r":\n.*?(?=^  /|\Z)", re.MULTILINE | re.DOTALL)
        match = pattern.search(source)
        if match is None:
            raise ValueError("Missing master path: " + p)
        source = source[: match.start()] + dumpblock({p: ops}, 2) + source[match.end() :]
    for n in sorted(reachable):
        new = names[n]
        block = dumpblock({new: convert(api["components"]["schemas"][n])}, 4)
        pattern = re.compile(r"^    " + re.escape(new) + r":\n.*?(?=^    [A-Za-z_]|^paths:)", re.MULTILINE | re.DOTALL)
        match = pattern.search(source)
        if match:
            source = source[: match.start()] + block + source[match.end() :]
        else:
            source = source.replace("paths:\n", block + "paths:\n", 1)
    yaml.safe_load(source)
    path.write_text(source)
    print(f"Synced {sum(len(ops) for ops in selected.values())} operations, {len(reachable)} schemas")


if __name__ == "__main__":
    sync()
