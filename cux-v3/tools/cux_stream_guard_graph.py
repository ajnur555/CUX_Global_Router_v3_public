"""Static import resolution for the stream guard's dependency graph."""

import ast
import posixpath

PY_EXT = (".py",)
JS_EXT = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")


def dependency_graph(files, contents, gaps, revision, js_imports):
    graph = {p: set() for p in files if p.endswith(PY_EXT + JS_EXT)}
    py_names = {}
    for path in sorted(graph):
        if path.endswith(PY_EXT):
            name = path[:-3].replace("/", ".")
            if name.endswith(".__init__"):
                name = name[:-9]
            py_names.setdefault(name, set()).add(path)
            if name.startswith("src."):
                py_names.setdefault(name[4:], set()).add(path)

    def python_target(name, importer):
        sibling = posixpath.join(posixpath.dirname(importer), name + ".py")
        if "." not in name and sibling in graph:
            return sibling
        matches = py_names.get(name, set())
        return next(iter(matches)) if len(matches) == 1 else None

    for path in sorted(graph):
        source = contents.get(path)
        if source is None:
            continue
        if path.endswith(PY_EXT):
            try:
                nodes = list(ast.walk(ast.parse(source, filename=path)))
            except (SyntaxError, ValueError, UnicodeError):
                gaps.append({"revision": revision, "path": path, "reason": "python_parse"})
                continue
            for node in nodes:
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        target = python_target(alias.name, path)
                        if target and target != path:
                            graph[path].add(target)
                elif isinstance(node, ast.ImportFrom):
                    parts = path.split("/")[:-1]
                    if node.level:
                        if node.level > len(parts):
                            gaps.append({"revision": revision, "path": path, "reason": "relative_python_import"})
                            continue
                        prefix = parts[:len(parts) - node.level + 1]
                        name = ".".join(prefix + ([node.module] if node.module else []))
                    else:
                        name = node.module or ""
                    for alias in node.names:
                        child = python_target(name + "." + alias.name, path) if name else python_target(alias.name, path)
                        target = child or python_target(name, path)
                        if target and target != path:
                            graph[path].add(target)
                    if node.level and not python_target(name, path) and not any(
                        python_target(name + "." + a.name, path) for a in node.names
                    ):
                        gaps.append({"revision": revision, "path": path, "reason": "unresolved_python_import"})
                elif isinstance(node, ast.Call):
                    name = node.func.id if isinstance(node.func, ast.Name) else getattr(node.func, "attr", "")
                    literals = []
                    if name in ("sibling_module", "_trusted_module") and node.args:
                        if isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                            literals.append(node.args[0].value)
                    elif name == "spec_from_file_location" and len(node.args) > 1:
                        for part in ast.walk(node.args[1]):
                            if (isinstance(part, ast.Call) and isinstance(part.func, ast.Attribute)
                                    and part.func.attr == "with_name" and part.args
                                    and isinstance(part.args[0], ast.Constant)
                                    and isinstance(part.args[0].value, str) and part.args[0].value.endswith(".py")):
                                literals.append(part.args[0].value[:-3])
                    for literal in literals:
                        target = python_target(literal, path)
                        if target and target != path:
                            graph[path].add(target)
                        elif not target:
                            gaps.append({"revision": revision, "path": path, "reason": "unresolved_python_loader",
                                         "specifier": literal})
        else:
            for spec in js_imports(source):
                if not spec.startswith("."):
                    continue
                base = posixpath.normpath(posixpath.join(posixpath.dirname(path), spec))
                candidates = [base] + [base + ext for ext in JS_EXT]
                if base.endswith((".js", ".mjs", ".cjs")):
                    candidates += [posixpath.splitext(base)[0] + ext for ext in JS_EXT]
                candidates += [base + "/index" + ext for ext in JS_EXT]
                target = next((p for p in candidates if p in graph), None)
                if target and target != path:
                    graph[path].add(target)
                elif target is None:
                    gaps.append({"revision": revision, "path": path, "reason": "unresolved_js_import", "specifier": spec})
    return graph
