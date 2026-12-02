"""Static scan of the package for AWS calls, shared by test_readonly and test_policy.

AWS access goes through client handles: `x = regional_client("svc")` or
`x = global_client("svc")` (module level or `self.x = ...`), the same methods on a
ScanContext (`ctx.global_client("sts")`), or a ScanContext shortcut such as
`ctx.cost_explorer()`. A call is a method called on such a handle, or directly on the
expression that produces it. `x.get_paginator("op")` counts as a call to `op`.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

PACKAGE = Path(__file__).resolve().parent.parent / "src" / "aws_finops_agent"
# The only module allowed to import boto3 and build sessions and clients.
CONTEXT_MODULE = "aws/context.py"

CLIENT_FACTORIES = ("regional_client", "global_client")
READ_PREFIXES = ("describe_", "get_", "list_", "batch_get_")
STS_METHODS = frozenset({"get_caller_identity"})
FORBIDDEN_SERVICES = frozenset({"ssm", "secretsmanager", "dynamodb", "sns", "athena"})
FORBIDDEN_TEXT = re.compile(r"(put_item|assume_role|PutItem|AssumeRole)\w*")
# Attributes a handle may expose that are not AWS calls. `meta` is left out on purpose:
# `x.meta.client` is the raw botocore client and would hide its calls from this scan.
CLIENT_ATTRIBUTES = frozenset({"exceptions"})
# Raw boto3 access that bypasses the handles: a ScanContext's session, or a dynamic import.
BYPASS_ATTRIBUTES = frozenset({"session"})


@dataclass(frozen=True)
class AwsCall:
    path: str
    line: int
    service: str
    method: str


@dataclass(frozen=True)
class Violation:
    path: str
    line: int
    message: str

    def __str__(self) -> str:
        return f"{self.path}:{self.line}: {self.message}"


def _shortcuts() -> dict[str, str]:
    """ScanContext methods that return one client: `def s3(self): return self.global_client("s3")`."""
    tree = ast.parse((PACKAGE / CONTEXT_MODULE).read_text())
    out: dict[str, str] = {}
    for cls in tree.body:
        if not (isinstance(cls, ast.ClassDef) and cls.name == "ScanContext"):
            continue
        for fn in cls.body:
            if not isinstance(fn, ast.FunctionDef) or len(fn.body) != 1:
                continue
            ret = fn.body[0]
            if (
                isinstance(ret, ast.Return)
                and isinstance(ret.value, ast.Call)
                and isinstance(ret.value.func, ast.Attribute)
                and ret.value.func.attr in CLIENT_FACTORIES
                and ret.value.args
                and isinstance(ret.value.args[0], ast.Constant)
                and isinstance(ret.value.args[0].value, str)
            ):
                out[fn.name] = ret.value.args[0].value
    return out


SHORTCUTS = _shortcuts()


def _key(node: ast.expr) -> str | None:
    """The binding key of a handle reference: `name` or `self.attr`."""
    if isinstance(node, ast.Name):
        return node.id
    if (
        isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == "self"
    ):
        return f"self.{node.attr}"
    return None


class _Scanner:
    def __init__(self, source: str, path: str) -> None:
        self.path = path
        self.tree = ast.parse(source)
        self.source = source
        self.calls: list[AwsCall] = []
        self.violations: list[Violation] = []
        self.bindings: dict[str, str] = {}
        self.parents: dict[ast.AST, ast.AST] = {}
        for parent in ast.walk(self.tree):
            for child in ast.iter_child_nodes(parent):
                self.parents[child] = parent

    def flag(self, node: ast.AST, message: str) -> None:
        self.violations.append(Violation(self.path, getattr(node, "lineno", 0), message))

    def factory_service(self, node: ast.expr) -> str | None:
        """The service of an expression that produces a client, else None."""
        if isinstance(node, ast.IfExp):
            body, orelse = self.factory_service(node.body), self.factory_service(node.orelse)
            if body is not None and body == orelse:
                return body
            if body is not None or orelse is not None:
                self.flag(node, "both branches must produce a client for the same service")
            return None
        if not isinstance(node, ast.Call):
            return None
        func = node.func
        name = func.id if isinstance(func, ast.Name) else None
        attr = func.attr if isinstance(func, ast.Attribute) else None
        if name in CLIENT_FACTORIES or attr in CLIENT_FACTORIES:
            first = node.args[0] if node.args else None
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                return first.value
            self.flag(node, "client service must be a string literal")
            return None
        if attr in SHORTCUTS and not node.args and not node.keywords:
            return SHORTCUTS[attr]
        return None

    def scan(self) -> None:
        self.check_imports()
        self.check_bypasses()
        self.check_text()
        self.collect_bindings()
        self.collect_calls()

    def check_imports(self) -> None:
        if self.path == CONTEXT_MODULE:
            return
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".")[0] == "boto3":
                        self.flag(node, "imports boto3 outside aws/context.py")
            elif isinstance(node, ast.ImportFrom):
                if (node.module or "").split(".")[0] == "boto3":
                    self.flag(node, "imports boto3 outside aws/context.py")
            elif (
                isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name)
                and node.value.id == "boto3"
            ):
                self.flag(node, f"uses boto3.{node.attr} outside aws/context.py")

    def check_bypasses(self) -> None:
        """Ways around the handles: the session, `__import__`, or a boto3 module name string."""
        if self.path == CONTEXT_MODULE:
            return
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Attribute) and node.attr in BYPASS_ATTRIBUTES:
                self.flag(node, f"uses .{node.attr} outside aws/context.py")
            elif isinstance(node, ast.Name) and node.id == "__import__":
                self.flag(node, "uses __import__")
            elif (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and node.value.split(".")[0] in ("boto3", "botocore")
            ):
                self.flag(node, f"names the {node.value} module outside aws/context.py")

    def module_handles(self) -> set[str]:
        """Handle names bound at module level, which other modules must not import."""
        return {key for key in self.bindings if not key.startswith("self.")}

    def check_text(self) -> None:
        for number, line in enumerate(self.source.splitlines(), start=1):
            match = FORBIDDEN_TEXT.search(line)
            if match:
                self.violations.append(Violation(self.path, number, f"references {match[0]}"))

    def collect_bindings(self) -> None:
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Assign):
                targets, value = node.targets, node.value
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                targets, value = [node.target], node.value
            else:
                continue
            service = self.factory_service(value)
            if service is None:
                continue
            for target in targets:
                key = _key(target)
                if key is None:
                    self.flag(node, "a client must be bound to a plain name or self attribute")
                elif self.bindings.get(key, service) != service:
                    self.flag(node, f"{key} is bound to clients of two services")
                else:
                    self.bindings[key] = service

    def handle_service(self, node: ast.expr) -> str | None:
        key = _key(node)
        if key is not None and key in self.bindings:
            return self.bindings[key]
        return None

    def collect_calls(self) -> None:
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                func = node.func
                service = self.handle_service(func.value)
                if service is None and isinstance(func.value, (ast.Call, ast.IfExp)):
                    service = self.factory_service(func.value)
                if service is not None:
                    self.record(node, service, func.attr)
            elif isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Load):
                self.check_escape(node)

    def check_escape(self, node: ast.Name | ast.Attribute) -> None:
        """A handle may only have methods called on it; it must not be passed around."""
        service = self.handle_service(node)
        if service is None:
            return
        parent = self.parents.get(node)
        if isinstance(parent, ast.Attribute) and parent.value is node:
            grand = self.parents.get(parent)
            if isinstance(grand, ast.Call) and grand.func is parent:
                return
            if parent.attr in CLIENT_ATTRIBUTES:
                return
            self.flag(node, f"{service} client attribute {parent.attr} used without a call")
            return
        if isinstance(parent, ast.Attribute):
            # `self` in `self.handle`: the handle itself is checked as the Attribute node.
            return
        self.flag(node, f"{service} client handle escapes; call its methods directly")

    def record(self, node: ast.Call, service: str, method: str) -> None:
        if method == "get_paginator":
            first = node.args[0] if node.args else None
            if not (isinstance(first, ast.Constant) and isinstance(first.value, str)):
                self.flag(node, "get_paginator needs a string literal operation")
                return
            method = first.value
        self.calls.append(AwsCall(self.path, node.lineno, service, method))
        if service in FORBIDDEN_SERVICES:
            self.flag(node, f"uses the forbidden {service} client")
        if service == "sts":
            if method not in STS_METHODS:
                self.flag(node, f"calls sts.{method}; STS is get_caller_identity only")
        elif not method.startswith(READ_PREFIXES):
            self.flag(node, f"calls {service}.{method}, which is not a read")


def scan_source(source: str, path: str = "<string>") -> tuple[list[AwsCall], list[Violation]]:
    scanner = _Scanner(source, path)
    scanner.scan()
    return scanner.calls, scanner.violations


def package_modules() -> list[Path]:
    return sorted(PACKAGE.rglob("*.py"))


def _dotted(path: str) -> str:
    """`analyzers/ec2_analyzer.py` -> `aws_finops_agent.analyzers.ec2_analyzer`."""
    parts = path.removesuffix(".py").split("/")
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join([PACKAGE.name, *parts])


def _imported_module(node: ast.ImportFrom, importer: str) -> str:
    if not node.level:
        return node.module or ""
    base = importer.split(".")[: -node.level]
    return ".".join([*base, node.module] if node.module else base)


def check_handle_imports(sources: dict[str, str]) -> list[Violation]:
    """A handle is used only in the module that binds it, where its calls are scanned.
    Importing it elsewhere (by name, or as an attribute of its module) would hide calls.
    """
    handles: dict[str, set[str]] = {}
    for path, source in sources.items():
        scanner = _Scanner(source, path)
        scanner.collect_bindings()
        handles[_dotted(path)] = scanner.module_handles()
    violations: list[Violation] = []
    for path, source in sources.items():
        importer = _dotted(path)
        if path.endswith("__init__.py"):
            importer += ".__init__"
        aliases: dict[str, str] = {}
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                module = _imported_module(node, importer)
                for alias in node.names:
                    if alias.name in handles.get(module, ()):
                        violations.append(Violation(
                            path, node.lineno, f"imports client handle {module}.{alias.name}"
                        ))
                    elif f"{module}.{alias.name}" in handles:
                        aliases[alias.asname or alias.name] = f"{module}.{alias.name}"
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in handles and alias.asname:
                        aliases[alias.asname] = alias.name
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name)
                and node.value.id in aliases
                and node.attr in handles[aliases[node.value.id]]
            ):
                violations.append(Violation(
                    path, node.lineno,
                    f"uses client handle {aliases[node.value.id]}.{node.attr} from another module",
                ))
    return violations


def scan_package() -> tuple[list[AwsCall], list[Violation]]:
    calls: list[AwsCall] = []
    violations: list[Violation] = []
    sources: dict[str, str] = {}
    for path in package_modules():
        rel = path.relative_to(PACKAGE).as_posix()
        sources[rel] = path.read_text()
        found, bad = scan_source(sources[rel], rel)
        calls.extend(found)
        violations.extend(bad)
    violations.extend(check_handle_imports(sources))
    return calls, violations
