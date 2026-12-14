"""Read a package and say what its code does, without running it.

`scan(files, manifest)` takes the unpacked package as a dict of file name to bytes and the manifest, and returns a `ScanResult`. It reads Python with `ast.parse`
and nothing else. It never imports a module of the package, never executes or compiles code to run it, and never writes a file. A test with a module that has an
import side effect proves it (tests/test_scan.py).

What it finds (the extension's own code only: every file that is not a dependency wheel under `wheels/`):

* data scopes used: `ctx.api.<verb>("/api/v1/...")` routes, `ctx.vault`, and the calls of a `TaskConnector` or `CalendarSource`;
* hosts contacted: every `http`, `https`, `ws` or `wss` address in a string, f-string, `+` or `.format` template, outside docstrings;
* hooks (`ext.before("<point>")`), `ctx.notice`, `ctx.credentials`, the System tier (from `parts`).

From these it computes the derived level (the highest level of what the code uses), the declared level (`risk.level(manifest)`) and the shown level
(the higher of the two), and it lists what the code uses but the manifest does not declare. Undeclared access blocks the install.

Code that this scanner cannot read is refused for every source (official, community and file): see `UNREADABLE_MESSAGE` and `RULES`.
The reading is an allowlist (`scanmods.py`): own code may import only its own package, `texzel_ext`, the SDK packages, its own wheels and the supported standard
library modules, a module is never a value, and the interpreter's internals are out of reach. A parse cannot see everything, so the sandbox stays the real boundary
(README, "What the scanner cannot catch").
A host or route that the code builds at run time is not refused. It is reported as a note ("cannot tell which host") because the sandbox holds the
extension to the declared host list whatever the code says.
"""

from __future__ import annotations

import ast
import io
import re
import sys
import zipfile
from collections.abc import Collection
from dataclasses import dataclass, field

from . import __version__, risk, routes, scanmods
from . import manifest as mf
from .ext import BEFORE_POINTS
from .scanmods import SUPPORTED_STDLIB  # noqa: F401  (the written list of supported standard library modules, shown to authors)

SCAN_VERSION = 1
MAX_OWN_BYTES = 20 * 1024 * 1024
MAX_FILES = 5000
MAX_EXEC_DEPTH = 3

UNREADABLE_MESSAGE = "This extension uses code outside what this SDK version supports, so Texzel cannot check it."
WAY_FORWARD = ("The way forward is a pull request to texzel-ext (https://github.com/Texzel/texzel-ext) that adds this capability to the SDK, with the extension and its tests passing. "
               "Once it is merged and released, extensions that use it can be installed.")
TOO_BIG_MESSAGE = "This package is too big for Texzel to check."
COMPILED_WHEEL_MESSAGE = "This library has compiled code, which Texzel does not load."

# Every rule that makes code unreadable for the scanner, with the plain words of the finding. The README table is this table.
RULES: dict[str, str] = {
    "exec_dynamic": "builds code at run time (exec or eval of something that is not a string written in the source)",
    "encoded_exec": "runs decoded or decrypted data as code",
    "exec_reference": "uses exec or eval as a value, so the scanner cannot see what it runs",
    "import_dynamic": "imports a module whose name is built at run time",
    "import_loader": "loads code from a file or a loader (importlib.util or importlib.machinery)",
    "dynamic_code": "builds or runs code objects (types.CodeType, types.FunctionType, code, codeop, runpy, zipimport)",
    "marshal_load": "loads marshal data (compiled code)",
    "pickle_load": "unpickles data (unpickling can run any code)",
    "ctypes": "calls compiled code through ctypes or cffi",
    "subprocess": "starts another program (subprocess, os.system, os.exec, os.spawn, multiprocessing)",
    "builtins_access": "reaches the built in functions through __builtins__ or getattr on a module, so the scanner cannot see what it calls",
    "compiled_file": "has a compiled file in its own code (.so, .pyd, .pyc, .dll, .dylib or a program)",
    "syntax_error": "has a file that Texzel cannot read as Python",
    "wheel_unknown": "is a bundled library that is not the file PyPI publishes under that name and version, so nobody can look up what is in it. Put your own code in the extension, or use the published wheel",
    "wheel_compiled": COMPILED_WHEEL_MESSAGE,
    "wheel_shadow": "is a bundled library that ships a top level name that the SDK or one of its dependencies already supplies, so it would replace the supplied one",
    "module_unsupported": "imports a module that this SDK version does not support (the list is scanmods.SUPPORTED_STDLIB, the SDK packages and the package's own wheels)",
    "module_value": "uses a module as a value, or reaches one module through another, so the scanner cannot see what it calls",
    "module_member": "uses a member of a module that can run code, load code, start a process or reach the interpreter",
    "import_star": "uses `import *`, which binds names that the scanner cannot see",
    "interpreter_internals": "reaches the interpreter (dunder names, frames, code objects)",
    "namespace_lookup": "looks up a name in globals(), locals() or vars() with a name that is built at run time",
    "builtin_reference": "takes exec, eval, compile, __import__, getattr, setattr, delattr, globals, vars, locals or breakpoint as a value",
    "builtin_rebind": "rebinds exec, eval, compile, __import__, getattr, setattr, delattr, globals, vars, locals or breakpoint",
    "type_of_function": "calls type() on a function or a lambda, which gives the class that builds functions",
    "raw_memory": "opens raw memory (/proc/<pid>/mem or /dev/mem)",
    "startup_file": "has a file that Python runs at start (.pth, sitecustomize.py or usercustomize.py)",
}

_IMPORT_RULES = {
    "subprocess": "subprocess", "_posixsubprocess": "subprocess", "multiprocessing": "subprocess", "pty": "subprocess", "pexpect": "subprocess",
    "ctypes": "ctypes", "_ctypes": "ctypes", "cffi": "ctypes",
    "code": "dynamic_code", "codeop": "dynamic_code", "runpy": "dynamic_code", "zipimport": "dynamic_code", "imp": "dynamic_code",
}
_NAME_RULES = {
    "os.system": "subprocess", "os.popen": "subprocess", "os.startfile": "subprocess",
    "marshal.load": "marshal_load", "marshal.loads": "marshal_load",
    "pickle.load": "pickle_load", "pickle.loads": "pickle_load", "pickle.Unpickler": "pickle_load", "_pickle.load": "pickle_load", "_pickle.loads": "pickle_load",
    "cPickle.load": "pickle_load", "cPickle.loads": "pickle_load", "dill.load": "pickle_load", "dill.loads": "pickle_load", "cloudpickle.load": "pickle_load",
    "cloudpickle.loads": "pickle_load", "shelve.open": "pickle_load", "jsonpickle.decode": "pickle_load", "joblib.load": "pickle_load",
    "importlib.util.spec_from_file_location": "import_loader", "importlib.util.spec_from_loader": "import_loader", "importlib.util.module_from_spec": "import_loader",
    "importlib.machinery.SourceFileLoader": "import_loader", "importlib.machinery.SourcelessFileLoader": "import_loader", "importlib.machinery.ExtensionFileLoader": "import_loader",
    "types.CodeType": "dynamic_code", "types.FunctionType": "dynamic_code", "types.LambdaType": "dynamic_code",
}
_NAME_PREFIXES = {"os.exec": "subprocess", "os.spawn": "subprocess", "os.posix_spawn": "subprocess", "os.fork": "subprocess",
                  "asyncio.create_subprocess_": "subprocess", "asyncio.subprocess.": "subprocess"}
# `getattr(<one of these modules>, <not a literal>)` is refused: it reaches any function of the module.
_GETATTR_MODULES = {"builtins", "importlib", "os", "pickle", "marshal", "types", "runpy", "subprocess", "ctypes"}
_DYNAMIC_CALLS = {"exec", "eval", "compile", "__import__", "builtins.exec", "builtins.eval", "builtins.compile", "builtins.__import__", "importlib.import_module", "importlib.__import__"}
_DECODERS = {"base64", "zlib", "bz2", "lzma", "gzip", "codecs", "binascii", "marshal", "pickle", "cryptography", "Crypto", "nacl", "binhex", "uu"}
_DECODER_ATTRS = {"decode", "decompress", "b64decode", "b32decode", "b16decode", "a85decode", "fromhex", "unhexlify", "decrypt", "unpad"}
_LOW_LEVEL = {"socket", "ssl", "http.client", "urllib.request", "urllib3", "requests", "httpx", "aiohttp", "websockets", "ftplib", "smtplib", "telnetlib", "asyncio.open_connection"}
_HTTP_VERBS = {"get", "post", "put", "patch", "delete", "head", "options", "request", "stream"}
_API_VERBS = {"get", "post", "put", "patch", "delete"}
_URL = re.compile(r"(?:https?|wss?)://([A-Za-z0-9._-]+)")
_URL_START = re.compile(r"(?:https?|wss?)://([A-Za-z0-9._-]*)")
_FORMAT_FIELD = re.compile(r"\{[^{}]*\}")
_PERCENT_FIELD = re.compile(r"%[-#0 +]*\d*(?:\.\d+)?[a-zA-Z]")
# Hosts that appear in code as names of XML or JSON documents, not as servers. A request to one is still held by the sandbox.
NAMESPACE_HOSTS = frozenset({"www.w3.org", "json-schema.org", "schemas.xmlsoap.org", "schemas.openxmlformats.org", "purl.org", "xmlns.com"})
LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1"})
_COMPILED_SUFFIXES = (".so", ".pyd", ".pyc", ".pyo", ".dll", ".dylib", ".exe")
_SKIP_FILES = {mf.FILE_NAME, "SHA256SUMS"}
_UNKNOWN = "\0"


@dataclass(frozen=True)
class Finding:
    """One thing the scanner found. `kind` is `scope`, `host`, `hook`, `notices`, `credentials`, `tier` or `forbidden_route` (what the code uses),
    `host_unknown`, `route_unknown`, `low_level_network` or `unused` (notes), or a rule of `RULES` (code that cannot be read)."""

    kind: str
    name: str
    file: str = ""
    line: int = 0
    what: str = ""

    def where(self) -> str:
        return (f"{self.file} line {self.line}" if self.line else self.file)

    def to_dict(self) -> dict:
        return {"kind": self.kind, "name": self.name, "file": self.file, "line": self.line, "what": self.what}


@dataclass
class ScanResult:
    sdk_version: str
    scan_version: int
    uses: list[Finding] = field(default_factory=list)
    undeclared: list[Finding] = field(default_factory=list)
    unreadable: list[Finding] = field(default_factory=list)
    missing: list[Finding] = field(default_factory=list)  # a schedule that the manifest declares and no code answers
    notes: list[Finding] = field(default_factory=list)
    wheels: list[dict] = field(default_factory=list)
    too_big: bool = False
    derived: str = "safe"
    declared: str = "safe"
    shown: str = "safe"

    @property
    def ok(self) -> bool:
        """False when the install must stop: undeclared access, unreadable code, or a package that is too big."""
        return not (self.undeclared or self.unreadable or self.too_big or self.missing)

    @property
    def scopes(self) -> list[str]:
        return sorted({u.name for u in self.uses if u.kind == "scope"})

    @property
    def hosts(self) -> list[str]:
        return sorted({u.name for u in self.uses if u.kind == "host"})

    @property
    def hooks(self) -> list[str]:
        return sorted({u.name for u in self.uses if u.kind == "hook"})

    @property
    def schedules(self) -> list[str]:
        """The schedules that the code answers (`@ext.schedule("name")`)."""
        return sorted({u.name for u in self.uses if u.kind == "schedule"})

    @property
    def webhooks(self) -> list[str]:
        """The incoming webhooks that the code answers (`@ext.webhook("name")`)."""
        return sorted({u.name for u in self.uses if u.kind == "webhook"})

    @property
    def tier(self) -> str:
        return "system" if any(u.kind == "tier" for u in self.uses) else "standard"

    @property
    def credentials(self) -> bool:
        return any(u.kind == "credentials" for u in self.uses)

    @property
    def hosts_unknown(self) -> bool:
        """True when the code connects to a host that it builds at run time ("cannot tell which host")."""
        return any(n.kind == "host_unknown" for n in self.notes)

    def problems(self, *, notes: bool = True) -> list[mf.Problem]:
        """The result as `Problem` lines, the form of `texzel ext validate` and of the server's install error. The codes are `scan_undeclared`, `scan_unreadable`
        and `scan_too_big` (errors), and `scan_host_unknown`, `scan_route_unknown`, `scan_low_level_network` and `scan_unused` (warnings, left out with `notes=False`)."""
        out: list[mf.Problem] = []
        if self.too_big:
            out.append(mf.Problem("scan_too_big", "", TOO_BIG_MESSAGE, f"Keep the own code under {MAX_OWN_BYTES // (1024 * 1024)} MB and {MAX_FILES} files. Dependencies belong in wheels."))
        for f in self.undeclared:
            out.append(mf.Problem("scan_undeclared", _PATHS.get(f.kind, ""), f"This package does more than its manifest says. {f.where()} {f.what} Texzel will not install it.", _fix_for(f)))
        for f in self.missing:
            if f.kind == "webhook_missing":
                out.append(mf.Problem("scan_webhook_missing", f"/webhooks/{f.name}", f"The manifest declares the webhook {f.name}, and no code answers it.", f'Add a function with @ext.webhook("{f.name}"), or remove the webhook.'))
                continue
            out.append(mf.Problem("scan_schedule_missing", f"/schedules/{f.name}", f"The manifest declares the schedule {f.name}, and no code answers it.", f'Add a function with @ext.schedule("{f.name}"), or remove the schedule.'))
        for f in self.unreadable:
            if f.kind == "wheel_compiled":  # the author needs another library, not a pull request: the text names the library and the ways out
                out.append(mf.Problem("scan_wheel_compiled", f"/{f.file}", f.what, "Bundle a pure Python wheel (py3-none-any) of this library, or remove it."))
                continue
            out.append(mf.Problem("scan_unreadable", f"/{f.file}", f"{UNREADABLE_MESSAGE} {f.where()}: {f.what}. {WAY_FORWARD}", "Remove that code, or open the pull request."))
        if notes:
            for n in self.notes:
                code = f"scan_{n.kind}"
                out.append(mf.Problem(code, _PATHS.get(n.kind, ""), n.what, "", "warning"))
        return out

    def to_dict(self) -> dict:
        """The form the server stores in `extensions.scan`."""
        return {"sdk_version": self.sdk_version, "scan_version": self.scan_version, "ok": self.ok, "derived": self.derived, "declared": self.declared, "shown": self.shown,
                "scopes": self.scopes, "hosts": self.hosts, "hooks": self.hooks, "schedules": self.schedules, "webhooks": self.webhooks, "tier": self.tier, "credentials": self.credentials, "hosts_unknown": self.hosts_unknown,
                "too_big": self.too_big, "uses": [u.to_dict() for u in self.uses], "undeclared": [u.to_dict() for u in self.undeclared],
                "unreadable": [u.to_dict() for u in self.unreadable], "notes": [n.to_dict() for n in self.notes], "wheels": list(self.wheels)}


_PATHS = {"host": "/permissions/network", "scope": "/permissions/data", "forbidden_route": "/permissions/data", "hook": "/hooks", "schedule": "/schedules", "webhook": "/webhooks", "notices": "/permissions/notices", "ai": "/permissions/ai",
          "credentials": "/permissions/credentials", "tier": "/tier", "unused": "/permissions"}


def _fix_for(f: Finding) -> str:
    return {"host": f"Add {f.name} to permissions.network, or remove the request.", "scope": f"Add {f.name} to permissions.data, or remove the call.",
            "forbidden_route": "Remove the call. An extension cannot use this route.", "hook": f"Add {f.name} to hooks, or remove the hook.", "schedule": f"Add {f.name} to schedules, or remove the handler.", "webhook": f"Add {f.name} to webhooks, or remove the handler.",
            "notices": "Add notices: true to permissions, or remove the call.", "ai": "Add ai: true to permissions, or remove the call.", "credentials": "Add credentials.direct to permissions, or remove the use.",
            "tier": "Set tier: system, or use a surface that every extension may use."}.get(f.kind, "")


# ---------------------------------------------------------------- reading one file


class _Reader:
    """The walk over the syntax tree of one file. It collects findings in lists of its owner and never runs anything."""

    def __init__(self, file: str, uses: list[Finding], notes: list[Finding], bad: list[Finding]):
        self.file, self.uses, self.notes, self.bad = file, uses, notes, bad
        self.aliases: dict[str, str] = {}
        self.consts: dict[str, str] = {}
        self.ctx: set[str] = {"ctx"}
        self.docstrings: set[int] = set()
        self.handled: set[int] = set()
        self.bound: set[str] = set()

    # --- helpers
    def use(self, kind: str, name: str, line: int, what: str = "") -> None:
        self.uses.append(Finding(kind, name, self.file, line, what))

    def refuse(self, rule: str, line: int, what: str = "") -> None:
        self.bad.append(Finding(rule, rule, self.file, line, what or RULES[rule]))

    def note(self, kind: str, line: int, what: str) -> None:
        self.notes.append(Finding(kind, kind, self.file, line, what))

    def resolve(self, node: ast.AST) -> str | None:
        """The dotted name of a Name or Attribute chain, with import aliases written out. None for anything else."""
        parts: list[str] = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return None
        parts.append(self.aliases.get(node.id, node.id))
        return ".".join(reversed(parts))

    def fold(self, node: ast.AST) -> str:
        """The text of a string expression, with `\\0` for each piece that is not known from the source."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.Name) and node.id in self.consts:
            return self.consts[node.id]
        if isinstance(node, ast.JoinedStr):
            return "".join(p.value if isinstance(p, ast.Constant) and isinstance(p.value, str) else _UNKNOWN for p in node.values)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return self.fold(node.left) + self.fold(node.right)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod) and isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
            return _PERCENT_FIELD.sub(_UNKNOWN, node.left.value)
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format" and isinstance(node.func.value, ast.Constant)
                and isinstance(node.func.value.value, str)):
            return _FORMAT_FIELD.sub(_UNKNOWN, node.func.value.value)
        return _UNKNOWN

    # --- the pre pass
    def prepare(self, tree: ast.AST) -> None:
        for node in ast.walk(tree):
            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):  # a docstring, or a string that is only a note
                self.docstrings.add(id(node.value))
            if isinstance(node, ast.Import):
                for a in node.names:
                    self.aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
                    self.bound.add(a.asname or a.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                for a in node.names:
                    self.aliases[a.asname or a.name] = f"{node.module}.{a.name}"
                    self.bound.add(a.asname or a.name)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                self.bound.add(node.name)
                if not isinstance(node, ast.ClassDef):
                    for a in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]:
                        self.bound.add(a.arg)
                        if a.annotation is not None and ast.unparse(a.annotation).rsplit(".", 1)[-1] == "Ctx":
                            self.ctx.add(a.arg)
        for node in tree.body if isinstance(tree, (ast.Module, ast.Interactive)) else []:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                self.consts[node.targets[0].id] = node.value.value
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                self.consts[node.target.id] = node.value.value
        for node in ast.walk(tree):  # `c = ctx` makes c a ctx too
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Name) and node.value.id in self.ctx:
                self.ctx.update(t.id for t in node.targets if isinstance(t, ast.Name))

    # --- the walk
    def read(self, tree: ast.AST, depth: int = 0, line_at: int = 0) -> None:
        self.prepare(tree)
        for node in ast.walk(tree):
            line = line_at or getattr(node, "lineno", 0)
            if isinstance(node, ast.Import):
                for a in node.names:
                    self.check_import(a.name, line)
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                self.check_import(node.module, line)
                for a in node.names:
                    self.check_name(f"{node.module}.{a.name}", line)
            elif isinstance(node, ast.Call):
                self.read_call(node, line, depth)
            elif isinstance(node, ast.Attribute):
                self.read_attribute(node, line)
            elif isinstance(node, ast.Name):
                self.read_name(node, line)
            elif isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in self.docstrings:
                self.read_string(node, line)
            elif isinstance(node, ast.ClassDef):
                self.read_class(node, line)

    def check_import(self, module: str, line: int) -> None:
        root = module.split(".")[0]
        if root in _IMPORT_RULES:
            self.refuse(_IMPORT_RULES[root], line, f"imports {module}, which {RULES[_IMPORT_RULES[root]]}")
        if module in _LOW_LEVEL or root in _LOW_LEVEL:
            self.note("low_level_network", line, f"{self.file} line {line} uses {module} directly. Only ctx.http goes through Texzel's egress proxy. The sandbox still holds the extension to the hosts in the manifest.")

    def check_name(self, qn: str, line: int) -> None:
        rule = _NAME_RULES.get(qn) or next((r for p, r in _NAME_PREFIXES.items() if qn.startswith(p)), None)
        if rule:
            self.refuse(rule, line, f"uses {qn}, which {RULES[rule]}")

    def read_attribute(self, node: ast.Attribute, line: int) -> None:
        qn = self.resolve(node)
        if qn:
            self.check_name(qn, line)
        if node.attr == "__builtins__":
            self.refuse("builtins_access", line)
        if qn in ("builtins.exec", "builtins.eval", "builtins.__import__") and id(node) not in self.handled:
            self.refuse("exec_reference", line, f"uses {qn} as a value, so the scanner cannot see what it runs")
        if isinstance(node.value, ast.Name) and node.value.id in self.ctx:
            if node.attr == "vault":
                self.use("scope", "vault:write", line, "uses ctx.vault, which needs vault:write.")
            elif node.attr == "recordings":
                self.use("scope", "transcript:read", line, "uses ctx.recordings, which needs transcript:read.")
            elif node.attr == "notice":
                self.use("notices", "notices", line, "calls ctx.notice, which needs permissions.notices.")
            elif node.attr == "credentials":
                self.use("credentials", "credentials", line, "uses ctx.credentials, which needs permissions.credentials.")
            elif node.attr == "ai":
                self.use("ai", "ai", line, "uses ctx.ai, which needs permissions.ai.")
            elif node.attr == "files":
                self.use("scope", "files:offer", line, "uses ctx.files, which needs files:offer.")
            elif node.attr == "mail":
                self.use("scope", "mail:send", line, "uses ctx.mail, which needs mail:send.")
            elif node.attr == "transfer":
                self.use("scope", "audio:read", line, "uses ctx.transfer, which needs audio:read.")
                self.use("transfer", "transfer", line, "uses ctx.transfer.")

    def read_name(self, node: ast.Name, line: int) -> None:
        if node.id == "__builtins__":
            self.refuse("builtins_access", line)
        elif id(node) not in self.handled and node.id in ("exec", "eval", "__import__") and isinstance(node.ctx, ast.Load) and node.id not in self.aliases:
            self.refuse("exec_reference" if node.id != "__import__" else "import_dynamic", line, f"uses {node.id} as a value, so the scanner cannot see what it runs" if node.id != "__import__" else "")

    def read_string(self, node: ast.Constant, line: int) -> None:
        text = node.value
        if text == "__builtins__":
            self.refuse("builtins_access", line)
        for m in _URL.finditer(text):
            host = m.group(1).lower().rstrip(".")
            if m.end() == len(text) and m.group(1).endswith((".", "-")):
                self.note("host_unknown", line, f"Texzel cannot tell which host {self.file} line {line} connects to (it builds the name at run time). The sandbox still holds it to the hosts in the manifest.")
            elif host and host not in LOCAL_HOSTS and host not in NAMESPACE_HOSTS:
                self.use("host", host, line, f"connects to {host}, which the manifest does not list.")
        if re.search(r"(?:https?|wss?)://$", text):
            self.note("host_unknown", line, f"Texzel cannot tell which host {self.file} line {line} connects to (it builds the name at run time). The sandbox still holds it to the hosts in the manifest.")

    def read_class(self, node: ast.ClassDef, line: int) -> None:
        bases = {(self.resolve(b) or "").rsplit(".", 1)[-1] for b in node.bases}
        methods = {n.name for n in node.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        wants: list[tuple[str, str]] = []
        if "CalendarSource" in bases:
            wants += [("calendar:read", "list_events"), ("calendar:write", "create_event"), ("calendar:write", "delete_event")]
        if "TaskConnector" in bases:
            wants += [("tasks:read", "list_items"), ("tasks:write", "create"), ("tasks:write", "update"), ("tasks:write", "delete")]
        for scope, method in wants:
            if method in methods:
                self.use("scope", scope, line, f"has a {method} call, which needs {scope}.")

    def read_call(self, node: ast.Call, line: int, depth: int) -> None:
        func = node.func
        qn = self.resolve(func)
        if qn in _DYNAMIC_CALLS and (qn != "compile" or "compile" not in self.bound):
            self.handled.add(id(func))
            self.read_dynamic(qn, node, line, depth)
        elif isinstance(func, ast.Name) and func.id in ("getattr", "setattr", "delattr") and func.id not in self.bound and node.args:
            self.read_getattr(node, line)
        if isinstance(func, ast.Attribute):
            owner = func.value
            if isinstance(owner, ast.Attribute) and isinstance(owner.value, ast.Name) and owner.value.id in self.ctx:
                if owner.attr == "api" and func.attr in (_API_VERBS | {"request"}):
                    self.read_api(node, func.attr, line)
                elif owner.attr == "http" and func.attr in _HTTP_VERBS:
                    self.read_http(node, func.attr, line)
            if func.attr == "before" and node.args and isinstance(node.args[0], ast.Constant) and node.args[0].value in BEFORE_POINTS:
                self.use("hook", node.args[0].value, line, f"answers the hook {node.args[0].value}, which the manifest does not list.")
            if func.attr == "schedule" and isinstance(owner, ast.Name) and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                self.use("schedule", node.args[0].value, line, f"answers the schedule {node.args[0].value}, which the manifest does not declare.")
            if func.attr == "webhook" and isinstance(owner, ast.Name) and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                self.use("webhook", node.args[0].value, line, f"answers the webhook {node.args[0].value}, which the manifest does not declare.")

    def read_dynamic(self, qn: str, node: ast.Call, line: int, depth: int) -> None:
        name = qn.rsplit(".", 1)[-1]
        arg = node.args[0] if node.args else None
        if arg is None:
            return
        literal = isinstance(arg, ast.Constant) and isinstance(arg.value, (str, bytes))
        if literal and name in ("__import__", "import_module"):
            if isinstance(arg.value, str):
                self.check_import(arg.value, line)
            return
        if literal and name == "compile":  # compile of a string that is written in the source: the string is read like the rest of the file
            source = arg.value if isinstance(arg.value, str) else arg.value.decode("utf-8", "replace")
            self.read_literal_source(source, "exec", line, depth)
            return
        if literal and name in ("exec", "eval"):
            source = arg.value if isinstance(arg.value, str) else arg.value.decode("utf-8", "replace")
            self.read_literal_source(source, name, line, depth)
            return
        if name in ("__import__", "import_module"):
            self.refuse("import_dynamic", line, f"{name}() imports a module whose name is built at run time")
        elif self.looks_encoded(arg):
            self.refuse("encoded_exec", line, f"{name}() runs decoded or decrypted data as code")
        else:
            self.refuse("exec_dynamic", line, f"{name}() runs code that is built at run time")

    def read_literal_source(self, source: str, name: str, line: int, depth: int) -> None:
        """exec or eval of a string written in the source: the string is Python too, so it is read like the rest of the file."""
        if depth >= MAX_EXEC_DEPTH:
            self.refuse("exec_dynamic", line, f"{name}() nests code in strings too deep to read")
            return
        try:
            tree = ast.parse(source, mode="eval" if name == "eval" else "exec")
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            self.refuse("syntax_error", line, f"{name}() runs a string that is not valid Python")
            return
        inner = _Reader(self.file, self.uses, self.notes, self.bad)
        inner.aliases, inner.ctx = dict(self.aliases), set(self.ctx)
        inner.read(tree, depth + 1, line)

    def looks_encoded(self, expr: ast.AST) -> bool:
        for n in ast.walk(expr):
            if isinstance(n, ast.Call):
                q = self.resolve(n.func)
                if q and (q.split(".")[0] in _DECODERS or q in ("bytes.fromhex", "bytearray.fromhex")):
                    return True
                if isinstance(n.func, ast.Attribute) and n.func.attr in _DECODER_ATTRS:
                    return True
        return False

    def read_getattr(self, node: ast.Call, line: int) -> None:
        """`getattr` is ordinary. It is refused only on a module that reaches any function (builtins, importlib, os, ...) with a name that is not a literal."""
        base = self.resolve(node.args[0]) or ""
        if base.split(".")[0] not in _GETATTR_MODULES and base not in _GETATTR_MODULES:
            return
        attr = node.args[1] if len(node.args) > 1 else None
        if isinstance(attr, ast.Constant) and isinstance(attr.value, str):
            self.check_name(f"{base}.{attr.value}", line)
            if f"{base}.{attr.value}" in _DYNAMIC_CALLS or attr.value in ("exec", "eval", "__import__"):
                self.refuse("builtins_access", line)
        else:
            self.refuse("builtins_access", line)

    def read_api(self, node: ast.Call, verb: str, line: int) -> None:
        if verb == "request":
            if len(node.args) < 2 or not (isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)):
                return
            method, target = node.args[0].value.upper(), node.args[1]
        else:
            method, target = verb.upper(), node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "url"), None)
        if target is None:
            return
        path = self.fold(target)
        if not path.startswith("/api/v1/"):
            if path.startswith(_UNKNOWN):
                self.note("route_unknown", line, f"Texzel cannot tell which route {self.file} line {line} calls. The sandbox still holds it to the data scopes in the manifest.")
            return
        need = routes.scope_for(method, path.replace(_UNKNOWN, "x"))
        if need == "ai:ask":
            self.use("ai", "ai", line, f"calls {method} {path}, which needs permissions.ai.")
        elif need:
            self.use("scope", need, line, f"calls {method} {path.replace(_UNKNOWN, '{x}')}, which needs {need}.")
        elif need is None and _UNKNOWN in path:
            self.note("route_unknown", line, f"Texzel cannot tell which route {self.file} line {line} calls. The sandbox still holds it to the data scopes in the manifest.")
        elif need is None:
            self.use("forbidden_route", f"{method} {path}", line, f"calls {method} {path}, which no extension may call.")

    def read_http(self, node: ast.Call, verb: str, line: int) -> None:
        idx = 1 if verb in ("request", "stream") else 0
        target = node.args[idx] if len(node.args) > idx else next((k.value for k in node.keywords if k.arg == "url"), None)
        if target is None:
            return
        m = _URL_START.match(self.fold(target))
        if not m or not m.group(1) or m.group(1).endswith((".", "-")):
            self.note("host_unknown", line, f"Texzel cannot tell which host {self.file} line {line} connects to (it builds the address at run time). The sandbox still holds it to the hosts in the manifest.")


@dataclass
class _Env:
    """What the whole package has: its own module names and the top level names that its wheels ship."""

    own_modules: frozenset[str] = frozenset()
    own_roots: frozenset[str] = frozenset()
    shipped: frozenset[str] = frozenset()
    own_exports: dict = field(default_factory=dict)  # own module name -> the names that its top level binds to a module (`import os as o` makes `o`)


def _strip_base(name: str) -> str:
    for base in ("src/", "code/"):
        if name.startswith(base):
            return name[len(base):]
    return name


def _own_env(own: dict[str, bytes], manifest: dict, shipped: set[str]) -> _Env:
    mods: set[str] = set()
    for n in own:
        if n.lower().endswith(".py"):
            parts = _strip_base(n)[:-3].split("/")
            if parts[-1] == "__init__":
                parts = parts[:-1]
            for i in range(1, len(parts) + 1):
                mods.add(".".join(parts[:i]))
        elif "/" in _strip_base(n):  # a folder with data files can still be a package without an __init__
            for i in range(1, len(_strip_base(n).split("/"))):
                mods.add(".".join(_strip_base(n).split("/")[:i]))
    roots = {m.split(".")[0] for m in mods}
    entry = manifest.get("entry") if isinstance(manifest.get("entry"), str) else ""
    if entry:
        roots.add(entry.split(":")[0].split(".")[0])
    env = _Env(frozenset(mods), frozenset(roots), frozenset(shipped))
    for n, data in own.items():
        if not n.lower().endswith(".py"):
            continue
        try:
            tree = ast.parse(data.decode("utf-8"))
        except (SyntaxError, ValueError, RecursionError, MemoryError, UnicodeDecodeError):
            continue
        guard = _Guard(n, env, [], tree)
        parts = _strip_base(n)[:-3].split("/")
        name = ".".join(parts[:-1] if parts[-1] == "__init__" else parts)
        env.own_exports[name] = {k for k, m in guard.binds(tree.body).items() if m and m not in env.own_modules}
    return env


_OBFUSCATORS_NAME = {"chr", "bytes", "bytearray", "reversed"}
_OBFUSCATORS_ATTR = {"join", "decode", "fromhex", "b64decode", "unhexlify", "translate", "encode"}
_RAW_MEMORY = re.compile(r"/proc/[^\s'\"]*?/mem\b|/proc/kcore|/dev/(?:k?mem|port)\b")
_FORMAT_DUNDER = re.compile(r"\{[^{}!:]*\.\s*__")
_FORMAT_ATTR = re.compile(r"\{[^{}!:]*\.\s*_")
_COMPS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


def _is_dunder(name: str) -> bool:
    return len(name) > 4 and name.startswith("__") and name.endswith("__")


class _Scope:
    __slots__ = ("kind", "bind")

    def __init__(self, kind: str, bind: dict[str, str | None]):
        self.kind, self.bind = kind, bind


class _Guard(ast.NodeVisitor):
    """The allowlist rules of the scanner: imports, modules that are not values, interpreter internals and the guarded built in functions.

    It follows which names are bound to which module in each scope (function, class, comprehension), so a parameter named like a module is not a module.
    It never runs the code. What it cannot decide (a name built in a variable far from the call) is listed in the README as not caught."""

    def __init__(self, file: str, env: _Env, bad: list[Finding], tree: ast.AST):
        self.file, self.env, self.bad = file, env, bad
        parts = _strip_base(file)[:-3].split("/") if file.lower().endswith(".py") else [""]
        self.pkg: list[str] = parts[:-1]
        self.scopes: list[_Scope] = []
        self.base_ok: set[int] = set()
        self.none_ok: set[int] = set()
        self.call_funcs: set[int] = set()
        self.class_ok: set[int] = set()
        self.docstrings: set[int] = set()
        self.strs: dict[str, set[str]] = {}
        self.funcs: set[str] = set()
        self.alias: dict[str, str] = {}
        self.handles: set[str] = set()
        self.in_annot = 0
        self.depth = 0
        self.line_at = 0
        self.prepare(tree)

    # --- helpers
    def refuse(self, rule: str, node: ast.AST | int, what: str = "") -> None:
        line = self.line_at or (node if isinstance(node, int) else getattr(node, "lineno", 0))
        what = what or RULES[rule]
        if rule in ("module_unsupported", "module_member"):
            for name, hint in scanmods.HINTS.items():
                if re.search(rf"(?<![\w.]){re.escape(name)}(?![\w])", what):
                    what = f"{what}. {hint}"
                    break
        self.bad.append(Finding(rule, rule, self.file, line, what))

    def named(self, n: ast.AST) -> str | None:
        """`module.Name` for a name that was imported from a module (`from types import TracebackType`) or for an attribute of a module (`types.TracebackType`)."""
        if isinstance(n, ast.Name):
            return self.alias.get(n.id)
        if isinstance(n, ast.Attribute):
            m = self.modof(n.value)
            return f"{m}.{n.attr}" if m else None
        return None

    def is_handle(self, n: ast.AST) -> bool:
        """A value that is a handle of asyncio: a name that was set from `call_later` and the like, or such a call."""
        if isinstance(n, ast.Name):
            return n.id in self.handles
        return isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in scanmods.HANDLE_MAKERS

    def prepare(self, tree: ast.AST) -> None:
        for node in ast.walk(tree):
            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                self.docstrings.add(id(node.value))
            elif isinstance(node, ast.Import):
                for a in node.names:
                    self.alias[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            elif isinstance(node, ast.ImportFrom) and node.module:
                for a in node.names:
                    self.alias[a.asname or a.name] = f"{node.module}.{a.name}"
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.funcs.add(node.name)
            elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Lambda):
                self.funcs.update(t.id for t in node.targets if isinstance(t, ast.Name))
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and isinstance(node.value, ast.Call) and self.is_handle(node.value):
                self.handles.update(t.id for t in (node.targets if isinstance(node, ast.Assign) else [node.target]) if isinstance(t, ast.Name))
        for _ in range(2):  # a string that is built from another named string
            for node in ast.walk(tree):
                pairs: list[tuple[ast.AST, ast.AST]] = []
                if isinstance(node, ast.Assign):
                    pairs = [(t, node.value) for t in node.targets]
                elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and node.value is not None:
                    pairs = [(node.target, node.value)]
                elif isinstance(node, (ast.For, ast.comprehension)) and isinstance(node.iter, (ast.Tuple, ast.List, ast.Set)):
                    for e in node.iter.elts:
                        if isinstance(e, ast.Constant) and isinstance(e.value, str) and isinstance(node.target, ast.Name):
                            self.strs.setdefault(node.target.id, set()).add(e.value)
                for t, v in pairs:
                    if isinstance(t, ast.Name):
                        for text, complete in self.texts(v):
                            if complete:
                                self.strs.setdefault(t.id, set()).add(text)

    def texts(self, n: ast.AST) -> list[tuple[str, bool]]:
        """The possible text of a string expression, and whether it is whole (True) or only the start of it (False)."""
        if isinstance(n, ast.Constant) and isinstance(n.value, str):
            return [(n.value, True)]
        if isinstance(n, ast.Name):
            return [(v, True) for v in sorted(self.strs[n.id])] if self.strs.get(n.id) else [("", False)]
        if isinstance(n, ast.JoinedStr):
            cur = [("", True)]
            for p in n.values:
                known = isinstance(p, ast.Constant)
                cur = [((a + str(p.value)) if (c and known) else a, c and known) for a, c in cur]
            return cur
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
            out: list[tuple[str, bool]] = []
            for a, ca in self.texts(n.left):
                if not ca:
                    out.append((a, False))
                else:
                    out += [(a + b, cb) for b, cb in self.texts(n.right)]
            return out[:8]
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Mult) and isinstance(n.right, ast.Constant) and isinstance(n.right.value, int) and 0 <= n.right.value <= 16:
            return [(a * n.right.value, c) for a, c in self.texts(n.left)]
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Mod) and isinstance(n.left, ast.Constant) and isinstance(n.left.value, str):
            return [(n.left.value.split("%", 1)[0], "%" not in n.left.value)]
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute):
            recv, attr, args = n.func.value, n.func.attr, n.args
            if attr == "join" and isinstance(recv, ast.Constant) and isinstance(recv.value, str) and len(args) == 1 and isinstance(args[0], (ast.List, ast.Tuple)) \
                    and all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in args[0].elts):
                return [(recv.value.join(e.value for e in args[0].elts), True)]
            if attr in ("lower", "upper") and not args:
                return [(a.lower() if attr == "lower" else a.upper(), c) for a, c in self.texts(recv)]
            if attr == "replace" and len(args) == 2 and all(isinstance(a, ast.Constant) and isinstance(a.value, str) for a in args):
                return [(a.replace(args[0].value, args[1].value), c) for a, c in self.texts(recv)] if args[0].value else [("", False)]
            if attr == "format" and isinstance(recv, ast.Constant) and isinstance(recv.value, str):
                return [(recv.value.split("{", 1)[0], "{" not in recv.value)]
        return [("", False)]

    def flat(self, n: ast.AST) -> str:
        """The text of a string expression for a pattern search. Each piece that is not known is `x`."""
        if isinstance(n, ast.Constant) and isinstance(n.value, str):
            return n.value
        if isinstance(n, ast.JoinedStr):
            return "".join(self.flat(p) if isinstance(p, ast.Constant) else "x" for p in n.values)
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
            return self.flat(n.left) + self.flat(n.right)
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Div):  # pathlib: Path("/proc") / "self" / "mem"
            return self.flat(n.left) + "/" + self.flat(n.right)
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Mod) and isinstance(n.left, ast.Constant) and isinstance(n.left.value, str):
            right = n.right.elts if isinstance(n.right, ast.Tuple) else [n.right]
            out = n.left.value
            for e in right:
                out = _PERCENT_FIELD.sub(lambda _m, t=self.flat(e): t, out, count=1)
            return out
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "join" and len(n.args) >= 1:
            sep = n.func.value.value if isinstance(n.func.value, ast.Constant) and isinstance(n.func.value.value, str) else "/"  # os.path.join(...) joins with a slash
            items = n.args[0].elts if len(n.args) == 1 and isinstance(n.args[0], (ast.List, ast.Tuple)) else n.args
            return sep.join(self.flat(e) for e in items)
        if isinstance(n, ast.Call) and (isinstance(n.func, ast.Name) and n.func.id in ("Path", "PurePath", "PosixPath", "PurePosixPath")
                                        or isinstance(n.func, ast.Attribute) and n.func.attr in ("Path", "PurePath", "PosixPath", "PurePosixPath")):
            return "/".join(self.flat(e) for e in n.args)
        return "x"

    # --- scopes
    def push(self, kind: str, bind: dict[str, str | None]) -> None:
        self.scopes.append(_Scope(kind, bind))

    def pop(self) -> None:
        self.scopes.pop()

    def lookup(self, name: str) -> tuple[bool, str | None]:
        """(found in some scope, the module that the name is bound to). A class scope is not seen from a function inside it."""
        for i in range(len(self.scopes) - 1, -1, -1):
            s = self.scopes[i]
            if s.kind == "class" and i != len(self.scopes) - 1:
                continue
            if name in s.bind:
                return True, s.bind[name]
        return False, None

    def rel(self, level: int, module: str | None) -> str | None:
        """The full name of a relative import, or None when it leaves the package."""
        up = level - 1
        if up >= len(self.pkg):
            return None
        base = self.pkg[:len(self.pkg) - up]
        return ".".join(base + ([module] if module else []))

    def is_module(self, full: str) -> bool:
        return full in scanmods.SUPPORTED or full in scanmods.PACKAGE_MODULE_NAMES or full in self.env.own_modules or (full.startswith("texzel_ext.") and full.count(".") == 1 and full.split(".")[1] in scanmods.TEXZEL_EXT_MODULES)

    def import_names(self, node: ast.AST) -> list[tuple[str, str | None]]:
        out: list[tuple[str, str | None]] = []
        if isinstance(node, ast.Import):
            for a in node.names:
                out.append((a.asname, a.name) if a.asname else (a.name.split(".")[0], a.name.split(".")[0]))
        elif isinstance(node, ast.ImportFrom):
            base = self.rel(node.level, node.module) if node.level else node.module
            for a in node.names:
                if a.name == "*" or base is None:
                    continue
                sub = f"{base}.{a.name}"
                out.append((a.asname or a.name, sub if self.is_module(sub) else None))
        return out

    def binds(self, nodes: list[ast.AST], args: ast.arguments | None = None) -> dict[str, str | None]:
        out: dict[str, str | None] = {}
        glob: set[str] = set()

        def put(name: str, mod: str | None = None) -> None:
            if mod is not None or name not in out:
                out[name] = mod

        if args is not None:
            for a in [*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg]:
                if a is not None:
                    put(a.arg)

        def walk(n: ast.AST) -> None:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                put(n.name)
                return
            if isinstance(n, ast.Lambda):
                return
            if isinstance(n, _COMPS):
                for sub in ast.walk(n):
                    if isinstance(sub, ast.NamedExpr) and isinstance(sub.target, ast.Name):
                        put(sub.target.id)
                return
            if isinstance(n, (ast.Import, ast.ImportFrom)):
                for name, mod in self.import_names(n):
                    put(name, mod)
            elif isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
                put(n.id)
            elif isinstance(n, ast.ExceptHandler) and n.name:
                put(n.name)
            elif isinstance(n, (ast.Global, ast.Nonlocal)):
                glob.update(n.names)
            elif isinstance(n, (ast.MatchAs, ast.MatchStar)) and n.name:
                put(n.name)
            elif isinstance(n, ast.MatchMapping) and n.rest:
                put(n.rest)
            for c in ast.iter_child_nodes(n):
                walk(c)

        for n in nodes:
            walk(n)
        return {k: v for k, v in out.items() if k not in glob}

    def modof(self, n: ast.AST) -> str | None:
        """The module that an expression is, when it is a name bound to a module, a submodule of one, or `__import__("name")`."""
        if isinstance(n, ast.Name):
            return self.lookup(n.id)[1]
        if isinstance(n, ast.Attribute):
            m = self.modof(n.value)
            return f"{m}.{n.attr}" if m and self.is_module(f"{m}.{n.attr}") else None
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "__import__" and not self.lookup("__import__")[0] and n.args \
                and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str):
            return n.args[0].value
        return None

    # --- imports
    def check_module(self, full: str, line: ast.AST | int) -> None:
        parts = full.split(".")
        root = parts[0]
        if root in _IMPORT_RULES:  # the rule that names the danger (`_Reader` says the same for an import statement, and the two findings are one)
            self.refuse(_IMPORT_RULES[root], line, f"imports {full}, which {RULES[_IMPORT_RULES[root]]}")
            return
        if full in scanmods.SUPPORTED:
            return
        if root == "texzel_ext":
            if len(parts) == 1 or parts[1] in scanmods.TEXZEL_EXT_MODULES:
                return
        elif root in sys.stdlib_module_names or root in sys.builtin_module_names:
            pass
        elif root in self.env.own_roots:
            return
        elif root in scanmods.PACKAGE_MODULES:
            if scanmods.PACKAGE_MODULES[root] is None or full in scanmods.PACKAGE_MODULES[root]:
                return
        elif root in scanmods.SDK_PACKAGES or root in self.env.shipped:
            if not set(parts) & scanmods.DENIED_PATH_PARTS:
                return
        self.refuse("module_unsupported", line, f"imports {full}, which this SDK version does not support")

    def class_import(self, node: ast.AST) -> None:
        if self.scopes[-1].kind == "class" and any(m for _, m in self.import_names(node)):
            self.refuse("module_value", node, "imports a module into a class, where it becomes an attribute that the scanner cannot follow")

    def visit_Import(self, node: ast.Import) -> None:
        self.class_import(node)
        for a in node.names:
            self.check_module(a.name, node)
            if a.asname in scanmods.GUARDED_BUILTINS:
                self.refuse("builtin_rebind", node, f"binds {a.asname}")

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        self.class_import(node)
        if node.level:
            base = self.rel(node.level, node.module)
            if base is None:
                self.refuse("module_unsupported", node, f"imports {'.' * node.level}{node.module or ''}, which leaves the package")
                return
        else:
            base = node.module or ""
            self.check_module(base, node)
        root = base.split(".")[0]
        own = root in self.env.own_roots and root not in sys.stdlib_module_names
        for a in node.names:
            n = a.name
            if (a.asname or n) in scanmods.GUARDED_BUILTINS:
                self.refuse("builtin_rebind", node, f"binds {a.asname or n}")
            if n == "*":
                self.refuse("import_star", node, f"imports * from {base}, which binds names that the scanner cannot see")
            elif base == "texzel_ext":
                import texzel_ext
                if n not in scanmods.TEXZEL_EXT_MODULES and n not in {*texzel_ext.__all__, "__version__", "schemas_dir"}:
                    self.refuse("module_unsupported", node, f"imports texzel_ext.{n}, which this SDK version does not support")
            elif own and n in self.env.own_exports.get(base, ()):
                self.refuse("module_value", node, f"imports {base}.{n}, which is a module that {base} imported")
            elif f"{base}.{n}" in scanmods.SUPPORTED or own and f"{base}.{n}" in self.env.own_modules:
                continue
            elif base in scanmods.MEMBERS and n not in scanmods.MEMBERS[base]:
                self.refuse("module_member", node, f"imports {base}.{n}, which this SDK version does not support")
            elif n in scanmods.DENY.get(base, ()):
                self.refuse("module_member", node, f"imports {base}.{n}, which this SDK version does not support")
            elif not own and (n in scanmods.UNSAFE_REACH or n.startswith("_") and not _is_dunder(n)) and base not in scanmods.MEMBERS:
                self.refuse("module_member", node, f"imports {base}.{n}, which is another module or a private name")
            elif n in scanmods.UNSAFE_REACH and own:
                self.refuse("module_value", node, f"imports {base}.{n}, which is another module reached through this one")

    # --- scopes in the walk
    def visit_Module(self, node: ast.Module) -> None:
        self.push("module", self.binds(node.body))
        self.generic_visit(node)
        self.pop()

    def annotation(self, node: ast.AST | None) -> None:
        if node is None:
            return
        self.in_annot += 1
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            self.inner(node.value, "eval", node.lineno)  # `typing.get_type_hints` and `functools.singledispatch` evaluate it
        else:
            self.visit(node)
        self.in_annot -= 1

    def visit_arg(self, node: ast.arg) -> None:
        self.annotation(node.annotation)

    def func(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        if self.scopes[-1].kind != "class" and node.name in scanmods.GUARDED_BUILTINS:
            self.refuse("builtin_rebind", node, f"defines {node.name}")
        for d in node.decorator_list:
            self.visit(d)
        self.visit(node.args)
        self.annotation(node.returns)
        self.push("function", self.binds(node.body, node.args))
        for s in node.body:
            self.visit(s)
        self.pop()

    visit_FunctionDef = visit_AsyncFunctionDef = func

    def visit_Lambda(self, node: ast.Lambda) -> None:
        self.visit(node.args)
        self.push("function", self.binds([], node.args))
        self.visit(node.body)
        self.pop()

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        if node.name in scanmods.GUARDED_BUILTINS:
            self.refuse("builtin_rebind", node, f"defines {node.name}")
        for n in [*node.decorator_list, *node.bases, *node.keywords]:
            self.visit(n)
        self.push("class", self.binds(node.body))
        for s in node.body:
            self.visit(s)
        self.pop()

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self.annotation(node.annotation)
        self.visit(node.target)
        if node.value is not None:
            self.visit(node.value)

    def comp(self, node: ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp) -> None:
        gens = node.generators
        self.visit(gens[0].iter)
        names: dict[str, str | None] = {n.id: None for g in gens for n in ast.walk(g.target) if isinstance(n, ast.Name)}
        self.push("comp", names)
        for i, g in enumerate(gens):
            self.visit(g.target)
            if i:
                self.visit(g.iter)
            for c in g.ifs:
                self.visit(c)
        for e in ([node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]):
            self.visit(e)
        self.pop()

    visit_ListComp = visit_SetComp = visit_DictComp = visit_GeneratorExp = comp

    def inner(self, source: str | bytes, mode: str, line: int) -> None:
        """A string that is run (exec, eval, compile of a literal) or evaluated (an annotation) is read with the same rules, in the same scope."""
        if self.depth >= MAX_EXEC_DEPTH:
            return
        try:
            tree = ast.parse(source if isinstance(source, str) else source.decode("utf-8", "replace"), mode=mode)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return  # `_Reader` refuses it as syntax_error where that is the case
        self.prepare(tree)
        saved, self.line_at = self.line_at, self.line_at or line
        self.depth += 1
        body = tree.body if isinstance(tree, ast.Module) else [tree.body]
        self.push("module", self.binds(body))
        for s in body:
            self.visit(s)
        self.pop()
        self.depth -= 1
        self.line_at = saved

    # --- names, attributes and strings
    def visit_Name(self, node: ast.Name) -> None:
        nid = node.id
        if isinstance(node.ctx, ast.Load):
            found, mod = self.lookup(nid)
            if mod is not None:
                if id(node) not in self.base_ok and id(node) not in self.none_ok:
                    self.refuse("module_value", node, f"uses the module {mod} as a value (a module may only be used as `{nid}.name`)")
            elif not found:
                if nid in scanmods.GUARDED_BUILTINS and id(node) not in self.call_funcs:
                    self.refuse("builtin_reference", node, f"uses {nid} as a value, so the scanner cannot see what it calls")
                elif _is_dunder(nid) and nid not in scanmods.DUNDER_NAMES:
                    self.refuse("interpreter_internals", node, f"uses {nid}, which reaches the interpreter")
            if self.named(node) == "types.TracebackType" and not self.in_annot:
                self.refuse("module_member", node, "uses types.TracebackType outside a type annotation, which this SDK version does not support")
        elif nid in scanmods.GUARDED_BUILTINS:
            self.refuse("builtin_rebind", node, f"binds the name {nid}")

    def visit_Compare(self, node: ast.Compare) -> None:
        ops = [node.left, *node.comparators]
        if len(ops) == 2 and any(isinstance(o, ast.Constant) and o.value is None for o in ops) and all(isinstance(o, (ast.Is, ast.IsNot, ast.Eq, ast.NotEq)) for o in node.ops):
            self.none_ok.update(id(o) for o in ops)  # `if yaml is None` does not pass the module on
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        attr = node.attr
        self.base_ok.add(id(node.value))
        if attr in ("__name__", "__qualname__") and isinstance(node.value, ast.Attribute) and node.value.attr == "__class__":
            self.class_ok.add(id(node.value))
        if _is_dunder(attr):
            if attr not in scanmods.DUNDER_ATTRS and not (attr == "__class__" and id(node) in self.class_ok):
                self.refuse("interpreter_internals", node, f"uses .{attr}, which reaches the interpreter")
        elif attr in scanmods.INTERNAL_ATTRS:
            self.refuse("interpreter_internals", node, f"uses .{attr}, which reaches the interpreter or loads code")
        owner = self.named(node.value)
        if owner in scanmods.GUARDED_TYPES and (owner == "types.TracebackType" or attr.startswith("_") and not _is_dunder(attr)) or \
                attr.startswith("_") and not _is_dunder(attr) and self.is_handle(node.value):
            self.refuse("module_member", node, f"uses .{attr} of {owner or 'a handle'}, which this SDK version does not support")
        if self.named(node) == "types.TracebackType" and not self.in_annot:
            self.refuse("module_member", node, "uses types.TracebackType outside a type annotation, which this SDK version does not support")
        m = self.modof(node.value)
        if m:
            own = m.split(".")[0] in self.env.own_roots and m.split(".")[0] not in sys.stdlib_module_names
            full = f"{m}.{attr}"
            if own and attr in self.env.own_exports.get(m, ()):
                self.refuse("module_value", node, f"reaches a module that {m} imported")
            elif attr in scanmods.UNSAFE_REACH and not (m in scanmods.MEMBERS and attr in scanmods.MEMBERS[m]):
                self.refuse("module_value", node, f"reaches the module {attr} through {m}")
            elif not _is_dunder(attr):
                if m in scanmods.MEMBERS and attr not in scanmods.MEMBERS[m] and full not in scanmods.SUPPORTED:
                    self.refuse("module_member", node, f"uses {full}, which this SDK version does not support")
                elif attr in scanmods.DENY.get(m, ()):
                    self.refuse("module_member", node, f"uses {full}, which this SDK version does not support")
                elif attr.startswith("_") and not own:
                    self.refuse("module_member", node, f"uses the private name {full}")
        if self.modof(node) and id(node) not in self.base_ok and id(node) not in self.none_ok:
            self.refuse("module_value", node, f"uses the module {self.modof(node)} as a value")
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        if isinstance(node.value, str) and id(node) not in self.docstrings:
            if _RAW_MEMORY.search(node.value):
                self.refuse("raw_memory", node)
            if _FORMAT_DUNDER.search(node.value):  # a format string (str.format, logging.Formatter with style "{") that reads a dunder attribute
                self.refuse("interpreter_internals", node, "has a format string that reads a dunder attribute, which can reach the interpreter")

    def visit_JoinedStr(self, node: ast.JoinedStr) -> None:
        if _RAW_MEMORY.search(self.flat(node)):
            self.refuse("raw_memory", node)
        self.generic_visit(node)

    def visit_BinOp(self, node: ast.BinOp) -> None:
        if isinstance(node.op, (ast.Add, ast.Div, ast.Mod)) and _RAW_MEMORY.search(self.flat(node)):
            self.refuse("raw_memory", node)
        self.generic_visit(node)

    def namespace_call(self, n: ast.AST) -> str | None:
        """`globals`, `locals` or `vars` when `n` is a call of one of them that is not rebound."""
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ("globals", "locals", "vars") and not self.lookup(n.func.id)[0]:
            return n.func.id
        return None

    def visit_Subscript(self, node: ast.Subscript) -> None:
        if self.namespace_call(node.value):
            key = node.slice
            literal = isinstance(key, ast.Constant) and isinstance(key.value, str)
            if not literal or _is_dunder(key.value) or key.value in scanmods.GUARDED_BUILTINS:
                self.refuse("namespace_lookup", node, "looks up a name in a namespace dictionary with a name that is built at run time or that is a guarded built in function")
        self.generic_visit(node)

    def obfuscated(self, n: ast.AST) -> bool:
        for sub in ast.walk(n):
            if isinstance(sub, ast.Call):
                f = sub.func
                if isinstance(f, ast.Name) and f.id in _OBFUSCATORS_NAME or isinstance(f, ast.Attribute) and f.attr in _OBFUSCATORS_ATTR:
                    return True
            elif isinstance(sub, ast.Subscript) and isinstance(sub.slice, ast.Slice) and sub.slice.step is not None:
                return True
        return False

    def check_attr_name(self, arg: ast.AST, node: ast.AST) -> None:
        """The name that `getattr`, `setattr`, `attrgetter` or `methodcaller` is given: a dunder or interpreter name, whole or as the start of a built name, is refused."""
        for text, complete in self.texts(arg):
            if complete:
                bad = [p for p in text.split(".") if _is_dunder(p) and p not in scanmods.DUNDER_ATTRS or p in scanmods.INTERNAL_ATTRS]
                if bad:
                    self.refuse("interpreter_internals", node, f"asks for the attribute {bad[0]}, which reaches the interpreter")
                    return
            elif text.startswith("__") or not text and self.obfuscated(arg):
                self.refuse("interpreter_internals", node, "builds an attribute name from pieces, and it can be a name that reaches the interpreter")
                return

    def visit_Call(self, node: ast.Call) -> None:
        f = node.func
        if isinstance(f, ast.Attribute) and f.attr == "join" and _RAW_MEMORY.search(self.flat(node)):
            self.refuse("raw_memory", node)
        if isinstance(f, ast.Name):
            self.call_funcs.add(id(f))
        free = isinstance(f, ast.Name) and not self.lookup(f.id)[0]
        if self.named(f) == "types.TracebackType":
            self.refuse("module_member", node, "calls types.TracebackType, which builds a traceback")
        last =(self.alias.get(f.id, f.id) if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else "").rsplit(".", 1)[-1]
        args = node.args
        if free and f.id == "breakpoint":
            self.refuse("builtin_reference", node, "calls breakpoint(), which runs the code that the PYTHONBREAKPOINT variable names")
        elif free and f.id in ("globals", "locals") or free and f.id == "vars" and not args:
            self.refuse("namespace_lookup", node, f"calls {f.id}(), which gives every name of the program, so the scanner cannot see which one is used")
        elif free and f.id in ("exec", "eval", "compile") and args and isinstance(args[0], ast.Constant) and isinstance(args[0].value, (str, bytes)):
            self.inner(args[0].value, "eval" if f.id == "eval" else "exec", node.lineno)
        elif free and f.id == "__import__" and args and isinstance(args[0], ast.Constant) and isinstance(args[0].value, str):
            self.check_module(args[0].value, node)
            if id(node) not in self.base_ok:
                self.refuse("module_value", node, f"uses the module {args[0].value} as a value")
        elif free and f.id == "type" and len(args) == 1 and not node.keywords:
            a = args[0]
            if isinstance(a, ast.Lambda) or isinstance(a, ast.Name) and a.id in self.funcs:
                self.refuse("type_of_function", node)
        if (last in ("getattr", "setattr", "delattr", "hasattr") and (free or isinstance(f, ast.Attribute))) and len(args) > 1:
            self.check_attr_name(args[1], node)
        elif last == "attrgetter":
            for a in args:
                self.check_attr_name(a, node)
        elif last == "methodcaller" and args:
            self.check_attr_name(args[0], node)
        elif last in ("__setattr__", "__delattr__"):
            for a in args[:2]:
                self.check_attr_name(a, node)
        if isinstance(f, ast.Attribute):
            if f.attr in ("format", "format_map") and isinstance(f.value, ast.Constant) and isinstance(f.value.value, str) and _FORMAT_ATTR.search(f.value.value):
                self.refuse("interpreter_internals", node, "has a format string that reads an attribute that starts with an underscore, which can reach the interpreter")
            ns = self.namespace_call(f.value)
            if ns and f.attr in ("get", "pop", "setdefault", "__getitem__") and not (args and isinstance(args[0], ast.Constant) and isinstance(args[0].value, str)
                                                                                     and not _is_dunder(args[0].value) and args[0].value not in scanmods.GUARDED_BUILTINS):
                self.refuse("namespace_lookup", node, f"looks up a name in {ns}() with a name that is built at run time")
        self.generic_visit(node)


def _wheel_tops(name: str, data: bytes) -> tuple[set[str], list[str]]:
    """The top level module names that a wheel ships, and files in it that Python runs at start (.pth). A wheel that cannot be opened gives its distribution name."""
    stem = name.rsplit("/", 1)[-1].removesuffix(".whl").split("-")[0]
    tops, startup = _zip_tops(data)
    tops |= {stem, stem.replace("-", "_"), stem.lower(), stem.lower().replace("-", "_")}
    return tops, startup


def wheel_import_names(data: bytes) -> set[str]:
    """The top level names that a wheel puts on `sys.path`, read from the files in it (not from its name)."""
    return _zip_tops(data)[0]


def _zip_tops(data: bytes) -> tuple[set[str], list[str]]:
    tops: set[str] = set()
    startup: list[str] = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for n in z.namelist():
                first = n.split("/")[0]
                if first.endswith((".dist-info", ".data", ".egg-info")) or first == "__pycache__":
                    if first.endswith(".dist-info") and n.endswith("top_level.txt"):
                        tops.update(t.strip() for t in z.read(n).decode("utf-8", "replace").split() if t.strip())
                    continue
                tops.add(first[:-3] if first.endswith(".py") else first)
                if n.endswith(".pth") or first in ("sitecustomize.py", "usercustomize.py"):
                    startup.append(n)
    except (zipfile.BadZipFile, OSError, ValueError, KeyError):
        pass
    return tops, startup


_COMPILED_MEMBER = (".so", ".pyd", ".dll", ".dylib")


def wheel_compiled(name: str, data: bytes) -> list[str]:
    """The files of a wheel that make it compiled: a shared library inside it, or a tag that is not `py3-none-any`. Python does not import `.so` files from a zip,
    so such a wheel fails at its first import. An empty list is a pure Python wheel."""
    found: list[str] = []
    tags = name.rsplit("/", 1)[-1].removesuffix(".whl").split("-")[-3:]
    if len(tags) == 3 and (tags[1] != "none" or tags[2] != "any"):
        found.append(f"the wheel tag {'-'.join(tags)}")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            found += [n for n in z.namelist() if n.lower().endswith(_COMPILED_MEMBER) or ".so." in n.lower()]
    except (zipfile.BadZipFile, OSError, ValueError):
        pass
    return found


WHEEL_ADVICE = ("What you can do: use a pure Python wheel of this library (the file name ends in py3-none-any.whl), or leave the library out and write that part yourself, "
                "or ask a web service to do the work with ctx.http. If the library has an optional compiled part and also publishes a pure Python wheel, bundle the pure one. "
                "{product} never uses the pure part of a compiled wheel, because it cannot tell which part Python will load.")


def wheel_library(name: str) -> str:
    """The library of a wheel file name, as `name version` (the part of the file name before the tags)."""
    parts = name.rsplit("/", 1)[-1].removesuffix(".whl").split("-")
    return f"{parts[0]} {parts[1]}" if len(parts) > 1 else parts[0]


def compiled_wheel_text(name: str, found: list[str], product: str = "Texzel") -> str:
    """The plain refusal for a wheel with compiled code: the fixed sentence, the library, what was found and what the author can do. The server and `texzel ext validate` use this one text."""
    found = sorted(found, key=lambda s: s.startswith("the wheel tag"))  # a file in the wheel first: it is what the author can look at
    first = found[0] if found else "compiled code"
    more = f" and {len(found) - 1} more" if len(found) > 1 else ""
    return f"{COMPILED_WHEEL_MESSAGE.replace('Texzel', product)} Library: {wheel_library(name)}. File: {name.rsplit('/', 1)[-1]}. Found: {first}{more}. {WHEEL_ADVICE.format(product=product)}"


def _read_source(file: str, text: str, uses: list[Finding], notes: list[Finding], bad: list[Finding], env: _Env | None = None) -> None:
    try:
        tree = ast.parse(text, filename=file)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as e:
        bad.append(Finding("syntax_error", "syntax_error", file, getattr(e, "lineno", 0) or 0, RULES["syntax_error"]))
        return
    _Reader(file, uses, notes, bad).read(tree)
    _Guard(file, env or _Env(), bad, tree).visit(tree)


def _is_compiled(name: str, data: bytes) -> bool:
    if name.lower().endswith(_COMPILED_SUFFIXES):
        return True
    pyc = len(data) > 16 and data[2:4] == b"\r\n" and 3300 <= int.from_bytes(data[:2], "little") < 3800  # the magic number of Python 3.8 to 3.13
    return data[:4] in (b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe") or (data[:2] == b"MZ" and b"PE\0\0" in data[:1024]) or pyc


def _wheel_info(name: str, data: bytes) -> dict:
    import hashlib
    stem = name.rsplit("/", 1)[-1]
    parts = stem.removesuffix(".whl").split("-")
    return {"file": stem, "name": parts[0], "version": parts[1] if len(parts) > 1 else "", "sha256": hashlib.sha256(data).hexdigest()}


# ---------------------------------------------------------------- the scan


def scan(files: dict[str, bytes], manifest: dict, *, known_wheels: Collection[str] = ()) -> ScanResult:
    """Read an unpacked package (`package.read` gives `(manifest, files)`) and say what its code uses. Never imports or runs anything from `files`.

    `known_wheels` has the SHA-256 of each wheel that PyPI publishes (`pypi.published(files)`). Wheels are not read, so any other wheel is refused."""
    result = ScanResult(__version__, SCAN_VERSION)
    own = {n: b for n, b in files.items() if n not in _SKIP_FILES and not n.startswith("wheels/")}
    bad: list[Finding] = []
    shipped: set[str] = set()
    for n, b in sorted(files.items()):
        if n.startswith("wheels/") and not n.endswith(".whl"):
            bad.append(Finding("wheel_unknown", "wheel_unknown", n, 0, "is in wheels/ but is not a wheel"))
        elif n.startswith("wheels/"):
            info = _wheel_info(n, b)
            result.wheels.append(info)
            if info["sha256"] not in known_wheels:
                bad.append(Finding("wheel_unknown", "wheel_unknown", n, 0, RULES["wheel_unknown"]))
            tops, startup = _wheel_tops(n, b)
            clash = sorted(t for t in tops if t in sys.stdlib_module_names or t in sys.builtin_module_names or t == "texzel_ext")
            for t in clash:
                bad.append(Finding("module_unsupported", "module_unsupported", n, 0, f"ships a module named {t}, which is the name of a standard library module (or of texzel_ext), so it could replace it"))
            supplied = sorted(t for t in tops if t in scanmods.SDK_SUPPLIED and t not in clash)
            for t in supplied:
                bad.append(Finding("wheel_shadow", "wheel_shadow", n, 0, f"ships a module named {t}, which the SDK or one of its dependencies already supplies. A wheel may not replace it"))
            for s in startup:
                bad.append(Finding("startup_file", "startup_file", n, 0, f"has the file {s}, which Python runs at start"))
            compiled = wheel_compiled(n, b)
            if compiled:
                bad.append(Finding("wheel_compiled", "wheel_compiled", n, 0, compiled_wheel_text(n, compiled)))
            shipped |= tops - set(clash) - set(supplied)
    if len(own) > MAX_FILES or sum(len(b) for b in own.values()) > MAX_OWN_BYTES:
        result.too_big = True
        return _finish(result, manifest)
    uses: list[Finding] = []
    notes: list[Finding] = []
    env = _own_env(own, manifest, shipped)
    for name, data in sorted(own.items()):
        base = name.rsplit("/", 1)[-1].lower()
        if base.endswith(".pth") or base in ("sitecustomize.py", "usercustomize.py"):
            bad.append(Finding("startup_file", "startup_file", name, 0, RULES["startup_file"]))
        if _is_compiled(name, data):
            bad.append(Finding("compiled_file", "compiled_file", name, 0, RULES["compiled_file"]))
        elif name.lower().endswith(".py"):
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                bad.append(Finding("syntax_error", "syntax_error", name, 0, "has a file that is not UTF-8 text"))
                continue
            try:
                _read_source(name, text, uses, notes, bad, env)
            except RecursionError:
                bad.append(Finding("syntax_error", "syntax_error", name, 0, "has code nested too deep for Texzel to read"))
    _tier_uses(manifest, uses)
    result.uses = _first_each(uses)
    result.unreadable = _first_each(bad)
    result.notes = _first_each(notes)
    return _finish(result, manifest)


def scan_folder(root, manifest: dict | None = None) -> ScanResult:
    """`scan` for a project folder, with the files that `texzel ext package` would put in the package."""
    import hashlib
    from pathlib import Path

    from . import codecheck, package
    root = Path(root)
    man = manifest if manifest is not None else mf.load(root)
    base = "src/" if (root / "src").is_dir() else ""
    # Name each file as the author sees it in the project (src/pkg/x.py), not as the package does (code/pkg/x.py).
    files = {(base + n[len("code/"):] if n.startswith("code/") else n): b for n, b in package.project_files(root, man).items()}
    # The wheels of the project count as published here, because this check is local and does not ask PyPI. `scan_package` asks at install. The checks that need no
    # network (a name that replaces a supplied package, compiled code) run now.
    wheels = {f"wheels/{w.name}": w.read_bytes() for w in codecheck.wheel_paths(root)}
    return scan(files | wheels, man, known_wheels={hashlib.sha256(b).hexdigest() for b in wheels.values()})


def scan_package(data: bytes, *, client=None) -> ScanResult:
    """`scan` for the bytes of a `.tzx`. Asks PyPI about the wheels in it, if it has any. Raises `package.PackageError` for a package that is not sound, and
    `pypi.PyPIUnavailable` when PyPI does not answer."""
    from . import package, pypi
    man, files = package.read(data)
    return scan(files, man, known_wheels=pypi.published(files, client))


def _first_each(found: list[Finding]) -> list[Finding]:
    """The first finding of each (kind, name, file), in file and line order."""
    seen: set[tuple[str, str, str]] = set()
    out = []
    for f in sorted(found, key=lambda f: (f.file, f.line, f.kind, f.name)):
        key = (f.kind, f.name, f.file)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def _tier_uses(manifest: dict, uses: list[Finding]) -> None:
    parts = manifest.get("parts") if isinstance(manifest.get("parts"), dict) else {}
    for s in parts.get("surfaces") or []:
        if isinstance(s, dict) and s.get("target") in mf.SYSTEM_TARGETS:
            uses.append(Finding("tier", "system", "texzel-extension.yaml", 0, f"has the surface {s.get('target')}, which is for System Extensions."))


def _finish(result: ScanResult, manifest: dict) -> ScanResult:
    perms = manifest.get("permissions") if isinstance(manifest.get("permissions"), dict) else {}
    declared_hosts = {h.lower() for h in risk.hosts(manifest) if not h.startswith("{")}
    setting_hosts = any(h.startswith("{") for h in risk.hosts(manifest))
    data = set(perms.get("data") or [])
    points = {h.get("point") for h in manifest.get("hooks") or [] if isinstance(h, dict)}
    declared_schedules = set(manifest.get("schedules") or {}) if isinstance(manifest.get("schedules"), dict) else set()
    declared_webhooks = set(manifest.get("webhooks") or {}) if isinstance(manifest.get("webhooks"), dict) else set()
    if manifest.get("kind") == "code" and not result.unreadable and not result.too_big:
        result.missing = [Finding("schedule_missing", n, "", 0, "") for n in sorted(declared_schedules - set(result.schedules))]
        result.missing += [Finding("webhook_missing", n, "", 0, "") for n in sorted(declared_webhooks - set(result.webhooks))]
    for u in result.uses:
        bad = (u.kind == "host" and not perms.get("network_any") and u.name not in declared_hosts
               or u.kind == "scope" and u.name not in data
               or u.kind == "forbidden_route"
               or u.kind == "hook" and u.name not in points
               or u.kind == "schedule" and u.name not in declared_schedules
               or u.kind == "webhook" and u.name not in declared_webhooks
               or u.kind == "notices" and not perms.get("notices")
               or u.kind == "ai" and not perms.get("ai")
               or u.kind == "credentials" and not perms.get("credentials")
               or u.kind == "tier" and manifest.get("tier") != "system")
        if bad:
            result.undeclared.append(u)
    if perms.get("network_any") or setting_hosts:  # a computed host is what the manifest already says
        result.notes = [n for n in result.notes if n.kind != "host_unknown"]
    result.notes += _unused(result, manifest, declared_hosts)
    if manifest.get("kind") == "code" and any(u.kind == "transfer" for u in result.uses) and not (declared_hosts or setting_hosts or perms.get("network_any")):
        result.notes.append(Finding("transfer_no_host", "transfer", "", 0, "The code uses ctx.transfer, and the manifest lists no host in permissions.network. A transfer goes only to a host that the owner approved, so none can work."))
    derived = {"kind": manifest.get("kind"), "permissions": {"data": result.scopes, "network": result.hosts, **({"notices": True} if any(u.kind == "notices" for u in result.uses) else {}),
                                                              **({"ai": True} if any(u.kind == "ai" for u in result.uses) else {}),
                                                              **({"credentials": {"direct": []}} if result.credentials else {})},
               "hooks": [{"point": p} for p in result.hooks], **({"webhooks": {n: {} for n in result.webhooks}} if result.webhooks else {}),
               **({"tier": "system"} if result.tier == "system" else {})}
    result.derived = risk.level(derived)
    result.declared = risk.level(manifest) if isinstance(manifest, dict) else "safe"
    result.shown = max(result.derived, result.declared, key=risk.LEVELS.index)
    return result


def _unused(result: ScanResult, manifest: dict, declared_hosts: set[str]) -> list[Finding]:
    """Permissions that the manifest has and the code does not use. The sandbox still grants them, so this is a note to the author."""
    if manifest.get("kind") != "code" or result.unreadable or result.too_big:
        return []
    perms = manifest.get("permissions") if isinstance(manifest.get("permissions"), dict) else {}
    out = []

    def add(name: str, what: str) -> None:
        out.append(Finding("unused", name, "", 0, f"{what} is in the manifest, but the code does not seem to use it. The sandbox still grants it, and the owner still sees it."))

    if not result.hosts_unknown:
        for h in sorted(declared_hosts - set(result.hosts)):
            add(h, f"The host {h}")
    if perms.get("notices") and not any(u.kind == "notices" for u in result.uses):
        add("notices", "permissions.notices")
    if perms.get("ai") and not any(u.kind == "ai" for u in result.uses):
        add("ai", "permissions.ai")
    if perms.get("credentials") and not result.credentials:
        add("credentials", "permissions.credentials")
    if "vault:write" in (perms.get("data") or []) and "vault:write" not in result.scopes:
        add("vault:write", "vault:write")
    if "files:offer" in (perms.get("data") or []) and "files:offer" not in result.scopes:
        add("files:offer", "files:offer")
    if "mail:send" in (perms.get("data") or []) and "mail:send" not in result.scopes:
        add("mail:send", "mail:send")
    return out
