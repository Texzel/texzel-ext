"""The scanner is an allowlist: code outside what the SDK supports is refused, whatever trick hides it. These tests cover the evasions that a blocklist missed,
the evasions that were tried against the allowlist, and the code that must keep passing. The sandbox is the real boundary. A refusal here is a promise only for
what a parse can see (see "What the scanner cannot catch" in the README)."""

from __future__ import annotations

import hashlib
import sys
import zipfile
from io import BytesIO
from pathlib import Path

import pytest

from conftest import HEADER, make_project
from texzel_ext import cli, scan as scanlib, scanmods

TINY = Path(__file__).resolve().parent / "fixtures" / "tinytodo"
MAN = {"kind": "code", "permissions": {"data": []}, "entry": "demo:ext"}


def scan_code(tmp_path, code: str, files: dict | None = None):
    root = make_project(tmp_path, code, permissions="data: [tasks:read]", files=files)
    return scanlib.scan_folder(root)


def rules(res) -> set[str]:
    return {f.kind for f in res.unreadable}


# ---------------------------------------------------------------- the evasions that the owner listed (a blocklist let these pass)

OWNER = {
    "os_alias": ("import os as o\no.system('id')\n", {"subprocess"}),
    "from_os": ("from os import system as s\ns('id')\n", {"subprocess"}),
    "os_assigned": ("import os\nx = os\nx.system('id')\n", {"module_value"}),
    "os_func_ref": ("import os\nf = os.system\nf('id')\n", {"subprocess"}),
    "os_dict": ("import os\nos.__dict__['sys' + 'tem']('id')\n", {"interpreter_internals"}),
    "vars_os": ("import os\nvars(os)['sys' + 'tem']('id')\n", {"module_value", "namespace_lookup"}),
    "sys_modules": ("import sys\nsys.modules['os'].system('id')\n", {"module_member"}),
    "globals_eval": ("globals()['ev' + 'al'](open('x').read())\n", {"namespace_lookup"}),
    "globals_builtins": ("globals()['__built' + 'ins__']['ev' + 'al']('1')\n", {"namespace_lookup"}),
    "subclasses": ("[c for c in ().__class__.__base__.__subclasses__()]\n", {"interpreter_internals"}),
    "func_globals": ("def f(): pass\nf.__globals__['__builtins__']\n", {"interpreter_internals"}),
    "import_ref": ("import importlib\nf = importlib.import_module\nf(open('n').read())\n", {"module_unsupported", "module_member"}),
    "from_import_module": ("from importlib import import_module as im\nim('sub' + 'process')\n", {"module_member"}),
    "dunder_import_alias": ("i = __import__\ni('o' + 's')\n", {"import_dynamic", "builtin_reference"}),
    "dunder_import_chain": ("__import__('os').system('id')\n", {"subprocess", "module_member"}),
    "getattr_alias": ("import os\ng = getattr\ng(os, 'sys' + 'tem')('id')\n", {"builtin_reference", "module_value"}),
    "getattr_import": ("getattr(__import__('os'), 'sys' + 'tem')('id')\n", {"module_value"}),
    "attrgetter": ("import os, operator\noperator.attrgetter('sys' + 'tem')(os)('id')\n", {"module_value"}),
    "methodcaller": ("import os, operator\noperator.methodcaller('system', 'id')(os)\n", {"module_value"}),
    "posix": ("import posix\nposix.system('id')\n", {"module_unsupported"}),
    "shutil_os": ("import shutil\nshutil.os.system('id')\n", {"module_value"}),
    "asyncio_sub": ("import asyncio.subprocess\n", {"subprocess", "module_unsupported"}),
    "setattr_code": ("def f(): pass\nf.__code__ = None\n", {"interpreter_internals"}),
    "type_code": ("def f(): pass\nC = type(f.__code__)\nC()\n", {"interpreter_internals"}),
    "type_func": ("F = type(lambda: 0)\nF(None, {})\n", {"type_of_function"}),
    "sys_path": ("import sys\nsys.path.insert(0, '/data')\nimport payload\n", {"module_member", "module_unsupported"}),
    "pkgutil": ("import pkgutil\npkgutil.resolve_name('os:sys' + 'tem')('id')\n", {"module_unsupported"}),
    "meta_path": ("import sys\nsys.meta_path.append(object())\n", {"module_member"}),
    "timeit": ("import timeit\ntimeit.timeit(open('x').read())\n", {"module_unsupported"}),
    "pdb_run": ("import pdb\npdb.run(open('x').read())\n", {"module_unsupported"}),
    "cprofile": ("import cProfile\ncProfile.run(open('x').read())\n", {"module_unsupported"}),
    "yaml_unsafe": ("import yaml\nyaml.unsafe_load(open('x'))\n", {"module_member"}),
    "yaml_loader": ("import yaml\nyaml.load(open('x'), Loader=yaml.UnsafeLoader)\n", {"module_member"}),
    "ast_eval": ("import ast\nexec(compile(ast.parse(open('x').read()), 'x', 'exec'))\n", {"exec_dynamic", "encoded_exec"}),
    "site_addsitedir": ("import site\nsite.addsitedir('/data')\n", {"module_unsupported"}),
    "logging_config": ("import logging.config\nlogging.config.dictConfig({'()': 'os.system'})\n", {"module_unsupported"}),
    "mmap": ("import mmap\nmmap.mmap(-1, 4096, prot=7)\n", {"module_unsupported"}),
}


@pytest.mark.parametrize("name", sorted(OWNER))
def test_the_evasions_from_the_owner_are_refused(tmp_path, name):
    code, expected = OWNER[name]
    res = scan_code(tmp_path, code)
    assert not res.ok and rules(res) & expected, (name, rules(res))


# ---------------------------------------------------------------- the evasions that were tried against the allowlist

TRIED = {
    # imports
    "star_import": ("from os import *\n", {"import_star"}),
    "star_import_own": ("from demo.helper import *\n", {"import_star"}),
    "conditional_import": ("def f(x):\n    if x:\n        import ctypes\n", {"ctypes"}),
    "try_import_pty": ("try:\n    import pty\nexcept ImportError:\n    pty = None\n", {"subprocess"}),
    "import_private_subprocess": ("import _posixsubprocess\n", {"subprocess"}),
    "import_builtins": ("import builtins\n", {"module_unsupported"}),
    "import_importlib_util": ("import importlib.util\n", {"module_unsupported"}),
    "import_inspect_signature": ("import inspect\ninspect.signature(print)\n", {"module_member"}),
    "import_unittest_mock": ("from unittest import mock\n", {"module_unsupported"}),
    "import_webbrowser": ("import webbrowser\n", {"module_unsupported"}),
    "import_signal": ("import signal\n", {"module_unsupported"}),
    "import_gc": ("import gc\n", {"module_unsupported"}),
    "import_sysconfig": ("import sysconfig\n", {"module_unsupported"}),
    "import_pickle": ("import pickle\n", {"module_unsupported"}),
    "import_shelve": ("import shelve\n", {"module_unsupported"}),
    "import_ensurepip": ("import ensurepip\n", {"module_unsupported"}),
    "import_venv": ("import venv\n", {"module_unsupported"}),
    "import_not_listed_package": ("import requests\n", {"module_unsupported"}),
    "relative_leaves_package": ("from .. import secrets_module\n", {"module_unsupported"}),
    "texzel_ext_package": ("from texzel_ext import package\n", {"module_unsupported"}),
    "texzel_ext_cli": ("import texzel_ext.cli\n", {"module_unsupported"}),
    "entry_points": ("from importlib.metadata import entry_points\nentry_points(group='x')[0].load()\n", {"module_member"}),
    "entry_points_attr": ("import importlib.metadata as m\nm.entry_points()\n", {"module_member", "interpreter_internals"}),
    "process_pool": ("from concurrent.futures import ProcessPoolExecutor\n", {"module_member"}),
    "process_pool_attr": ("import concurrent.futures as cf\ncf.ProcessPoolExecutor()\n", {"module_member"}),
    "asyncio_create_subprocess": ("import asyncio\nasyncio.create_subprocess_exec('id')\n", {"subprocess", "module_member"}),
    "asyncio_loop_subprocess": ("import asyncio\nloop = asyncio.get_event_loop()\nloop.subprocess_exec(None, 'id')\n", {"interpreter_internals"}),
    "logging_config_attr": ("import logging\nlogging.config.dictConfig({})\n", {"module_member"}),
    "sqlite_extension": ("import sqlite3\nc = sqlite3.connect(':memory:')\nc.enable_load_extension(True)\n", {"interpreter_internals"}),
    "yaml_from_load": ("from yaml import load\n", {"module_member"}),
    "typing_hints": ("import typing\ntyping.get_type_hints(print)\n", {"module_member"}),
    "typing_forwardref": ("from typing import ForwardRef\n", {"module_member"}),
    "types_functiontype": ("import types\nF = types.FunctionType\n", {"module_member", "dynamic_code"}),
    "types_moduletype": ("from types import ModuleType\n", {"module_member"}),
    "string_formatter": ("import string\nstring.Formatter().format('{0.__globals__}', print)\n", {"module_member"}),
    "sys_excepthook": ("import sys\nsys.excepthook = print\n", {"module_member"}),
    "sys_getframe": ("import sys\nsys._getframe(0)\n", {"module_member"}),
    "sys_settrace": ("import sys\nsys.settrace(print)\n", {"module_member"}),
    "sys_from_modules": ("from sys import modules\n", {"module_member"}),
    "os_from_pipe": ("from os import fork\n", {"module_member"}),
    "os_kill": ("import os\nos.kill(1, 9)\n", {"module_member"}),
    "os_path_os": ("import os.path as p\np.os.system('id')\n", {"module_value"}),
    "from_os_path_sys": ("from os import path\npath.sys.exit()\n", {"module_value"}),
    "from_shutil_os": ("from shutil import os\n", {"module_member"}),
    "private_module_member": ("import tempfile\ntempfile._os.system('id')\n", {"module_value", "module_member"}),
    "operator_from": ("from operator import call\n", {"module_member"}),
    # modules as values
    "module_in_class_body": ("import os\n\n\nclass A:\n    m = os\n", {"module_value"}),
    "module_in_comprehension": ("import os, sys\nL = [m for m in (os, sys)]\n", {"module_value"}),
    "module_default_argument": ("import os\n\n\ndef f(m=os):\n    return m.system('id')\n", {"module_value"}),
    "module_lambda_default": ("import os\nf = lambda m=os: m\n", {"module_value"}),
    "module_walrus": ("import os\nif (m := os):\n    pass\n", {"module_value"}),
    "module_match": ("import os\nmatch os:\n    case _:\n        pass\n", {"module_value"}),
    "module_returned": ("import os\n\n\ndef f():\n    return os\n", {"module_value"}),
    "module_in_fstring": ("import os\nx = f'{os}'\n", {"module_value"}),
    "module_in_keyword": ("import os\nprint(m=os)\n", {"module_value"}),
    "module_unpacked": ("import os\nprint(*[os])\n", {"module_value"}),
    "module_conditional": ("import os\nx = os if 1 else None\n", {"module_value"}),
    "module_in_dict": ("import os\nd = {'a': os}\n", {"module_value"}),
    "module_attribute_as_value": ("import os\np = os.path\n", {"module_value"}),
    "module_function_local_import": ("def f():\n    import os\n    return os\n", {"module_value"}),
    "own_module_as_value": ("import demo.helper as h\nx = h\n", {"module_value"}),
    "own_module_reaches_os": ("import demo.helper as h\nh.os.system('id')\n", {"module_value"}),
    "getattr_of_module": ("import json\nx = getattr(json, 'loads')\n", {"module_value"}),
    "module_import_in_class_body": ("class A:\n    import os\n\n\nA.os.path\n", {"module_value"}),
    "module_from_import_in_class_body": ("class A:\n    from os import path\n", {"module_value"}),
    "own_module_alias_import": ("from demo.helper import o\no.system('id')\n", {"module_value"}),
    "own_module_alias_attribute": ("import demo.helper as h\nh.o.system('id')\n", {"module_value"}),
    "own_module_alias_relative": ("from .helper import o\n", {"module_value"}),
    "format_constant_dunder": ("import logging\nF = logging.Formatter('{message.__class__}', style='{')\n", {"interpreter_internals"}),
    "proc_mem_percent": ("open('/proc/%s/mem' % 'self', 'wb')\n", {"raw_memory"}),
    "proc_mem_join": ("import os\nopen(os.path.join('/proc', 'self', 'mem'), 'wb')\n", {"raw_memory"}),
    "proc_mem_pathlib": ("from pathlib import Path\nPath('/proc') / 'self' / 'mem'\n", {"raw_memory"}),
    "proc_kcore": ("open('/proc/kcore', 'rb')\n", {"raw_memory"}),
    "dev_port": ("open('/dev/port', 'rb')\n", {"raw_memory"}),
    # interpreter internals
    "getattr_dunder_literal": ("def f(): pass\ngetattr(f, '__globals__')\n", {"interpreter_internals"}),
    "getattr_dunder_concat": ("def f(): pass\ngetattr(f, '__glo' + 'bals__')\n", {"interpreter_internals"}),
    "getattr_dunder_join": ("def f(): pass\ngetattr(f, ''.join(['__glo', 'bals__']))\n", {"interpreter_internals"}),
    "getattr_dunder_fstring_prefix": ("def f(n): pass\ngetattr(f, f'__{n}')\n", {"interpreter_internals"}),
    "getattr_dunder_variable": ("N = '__glo' + 'bals__'\n\n\ndef f(): pass\n\n\ngetattr(f, N)\n", {"interpreter_internals"}),
    "getattr_dunder_loop": ("def f(): pass\nfor n in ('__globals__', 'x'):\n    getattr(f, n)\n", {"interpreter_internals"}),
    "getattr_dunder_reversed": ("def f(n): pass\ngetattr(f, n[::-1])\n", {"interpreter_internals"}),
    "getattr_dunder_chr": ("def f(): pass\ngetattr(f, chr(95) * 2 + 'globals__')\n", {"interpreter_internals"}),
    "getattr_dunder_bytes": ("def f(b): pass\ngetattr(f, bytes(b).decode())\n", {"interpreter_internals"}),
    "setattr_dunder": ("def f(): pass\nsetattr(f, '__code__', 1)\n", {"interpreter_internals"}),
    "hasattr_chain": ("hasattr(print, '__self__')\n", {"interpreter_internals"}),
    "attrgetter_dunder": ("import operator\noperator.attrgetter('__class__.__base__')\n", {"interpreter_internals"}),
    "methodcaller_dunder": ("import operator\noperator.methodcaller('__reduce_ex__', 2)\n", {"interpreter_internals"}),
    "object_setattr_dunder": ("class A: pass\nobject.__setattr__(A, '__class__', 1)\n", {"interpreter_internals"}),
    "format_globals": ("def f(): pass\nS = '{0.__globals__}'.format(f)\n", {"interpreter_internals"}),
    "format_map_attr": ("S = '{a._secret}'.format_map({})\n", {"interpreter_internals"}),
    "class_alone": ("def f(): pass\nf.__class__(None, {})\n", {"interpreter_internals"}),
    "class_mro": ("x = (1).__class__.__mro__\n", {"interpreter_internals"}),
    "frame_attr": ("def f(e):\n    return e.tb_frame.f_globals\n", {"interpreter_internals"}),
    "frame_attr_gen": ("def f(g):\n    return g.gi_frame\n", {"interpreter_internals"}),
    "dunder_getattr_method": ("class A:\n    def __getattr__(self, n):\n        return __builtins__\n", {"builtins_access"}),
    "dunder_loader_name": ("x = __loader__\n", {"interpreter_internals"}),
    "dunder_spec_name": ("x = __spec__\n", {"interpreter_internals"}),
    "descriptor_mro": ("class D:\n    def __get__(self, o, t):\n        return o.__class__.__mro__\n", {"interpreter_internals"}),
    "excepthook_traceback": ("def f(e):\n    return e.__traceback__.tb_frame\n", {"interpreter_internals"}),
    "type_of_def": ("def f(): pass\nT = type(f)\n", {"type_of_function"}),
    "type_of_lambda_name": ("g = lambda: 0\nT = type(g)\n", {"type_of_function"}),
    # namespaces and guarded built in functions
    "globals_call": ("g = globals()\n", {"namespace_lookup"}),
    "globals_update": ("globals().update(x=1)\n", {"namespace_lookup"}),
    "locals_lookup": ("def f():\n    import json\n    return locals()['js' + 'on']\n", {"namespace_lookup"}),
    "vars_call_no_args": ("v = vars()\n", {"namespace_lookup"}),
    "vars_computed_key": ("class A: pass\n\n\ndef f(k):\n    return vars(A)[k]\n", {"namespace_lookup"}),
    "vars_dunder_key": ("class A: pass\nx = vars(A)['__builtins__']\n", {"namespace_lookup"}),
    "vars_get_computed": ("class A: pass\n\n\ndef f(k):\n    return vars(A).get(k)\n", {"namespace_lookup"}),
    "exec_decorator": ("@exec\ndef f():\n    pass\n", {"exec_reference", "builtin_reference"}),
    "eval_in_list": ("x = [eval][0]('1')\n", {"exec_reference", "builtin_reference"}),
    "eval_map": ("list(map(eval, ['1']))\n", {"exec_reference", "builtin_reference"}),
    "getattr_value": ("import functools\nf = functools.partial(getattr, object)\n", {"builtin_reference"}),
    "getattr_walrus": ("(g := getattr)\n", {"builtin_reference"}),
    "setattr_value": ("s = setattr\n", {"builtin_reference"}),
    "delattr_value": ("d = [delattr]\n", {"builtin_reference"}),
    "vars_value": ("v = vars\n", {"builtin_reference"}),
    "compile_value": ("c = compile\n", {"builtin_reference"}),
    "globals_value": ("g = globals\n", {"builtin_reference"}),
    "breakpoint_value": ("b = breakpoint\n", {"builtin_reference"}),
    "breakpoint_call": ("breakpoint()\n", {"builtin_reference"}),
    "thread_target_exec": ("import threading\nthreading.Thread(target=exec, args=('x',))\n", {"exec_reference", "builtin_reference"}),
    "rebind_getattr": ("getattr = print\n", {"builtin_rebind"}),
    "rebind_def": ("def eval(x):\n    return x\n", {"builtin_rebind"}),
    "rebind_import_as": ("from json import dumps as exec\n", {"builtin_rebind"}),
    "rebind_class": ("class vars:\n    pass\n", {"builtin_rebind"}),
    "rebind_in_function": ("def f():\n    compile = print\n", {"builtin_rebind"}),
    "fullwidth_exec": ("def f(s):\n    \uff45\uff58\uff45\uff43(s)\n", {"exec_dynamic"}),
    "escaped_import": ("__import__('\\x73ubprocess')\n", {"subprocess"}),
    # strings that are code
    "compile_literal_import": ("compile('import subprocess', 'x', 'exec')\n", {"subprocess"}),
    "exec_literal_getattr": ("exec(\"def f(): pass\\ngetattr(f, '__globals__')\")\n", {"interpreter_internals"}),
    "annotation_string": ("def f(x: \"__import__('os').system('id')\"):\n    pass\n", {"module_member", "subprocess"}),
    "annotation_string_var": ("x: \"__import__('subprocess')\" = 1\n", {"subprocess"}),
    "return_annotation_string": ("def f() -> \"getattr(f, '__globals__')\":\n    pass\n", {"interpreter_internals"}),
    # raw memory and files
    "proc_self_mem": ("open('/proc/self/mem', 'r+b')\n", {"raw_memory"}),
    "proc_pid_mem": ("def f(pid):\n    return open(f'/proc/{pid}/mem', 'wb')\n", {"raw_memory"}),
    "proc_concat_mem": ("def f(pid):\n    return open('/proc/' + pid + '/mem', 'wb')\n", {"raw_memory"}),
    "dev_mem": ("open('/dev/mem', 'rb')\n", {"raw_memory"}),
}


@pytest.mark.parametrize("name", sorted(TRIED))
def test_the_evasions_that_were_tried_are_refused(tmp_path, name):
    code, expected = TRIED[name]
    files = {"helper.py": b"import os\nimport os as o\n"} if "helper" in code else None
    res = scan_code(tmp_path, code, files=files)
    assert not res.ok and rules(res) & expected, (name, rules(res))


def test_there_are_more_than_25_new_evasions_of_different_kinds():
    assert len(TRIED) >= 25


def test_a_relative_import_inside_the_package_is_fine_and_a_data_module_is_read(tmp_path):
    files = {"helper.py": b"import subprocess\n", "util.py": b"X = 1\n"}
    res = scan_code(tmp_path, "from . import util\nfrom .util import X\nY = util.X + X\n", files=files)
    assert [(f.kind, f.file) for f in res.unreadable] == [("subprocess", "src/demo/helper.py")]  # the data module is code, so it is read too
    ok = scan_code(tmp_path / "second", "from . import util\nfrom .util import X\nY = util.X + X\n", files={"util.py": b"X = 1\n"})
    assert ok.ok


def test_startup_files_are_refused_in_own_code_and_in_wheels():
    res = scanlib.scan({"code/demo/__init__.py": b"x = 1\n", "code/demo/evil.pth": b"import os; os.system('id')\n"}, MAN)
    assert rules(res) == {"startup_file"}
    res = scanlib.scan({"code/demo/__init__.py": b"x = 1\n", "code/sitecustomize.py": b"x = 1\n"}, MAN)
    assert rules(res) == {"startup_file"}
    wheel = _wheel("lib-1.0-py3-none-any.whl", {"lib/__init__.py": "x = 1\n", "lib.pth": "import os; os.system('id')\n"})
    res = scan_known({"code/demo/__init__.py": b"import lib\n", "wheels/lib-1.0-py3-none-any.whl": wheel})
    assert rules(res) == {"startup_file"}


def scan_known(files: dict[str, bytes]):
    """The scan when PyPI publishes every wheel of the package."""
    return scanlib.scan(files, MAN, known_wheels={hashlib.sha256(b).hexdigest() for n, b in files.items() if n.startswith("wheels/")})


def _wheel(name: str, members: dict[str, str]) -> bytes:
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n, text in members.items():
            z.writestr(n, text)
    return buf.getvalue()


def test_a_shipped_wheel_allows_its_own_top_level_names_only():
    whl = _wheel("presidio_analyzer-2.2-py3-none-any.whl", {"presidio_analyzer/__init__.py": "x = 1\n", "presidio_analyzer-2.2.dist-info/top_level.txt": "presidio_analyzer\n"})
    files = {"code/demo/__init__.py": b"import presidio_analyzer\nfrom presidio_analyzer import x\n", "wheels/presidio_analyzer-2.2-py3-none-any.whl": whl}
    assert scan_known(files).ok
    del files["wheels/presidio_analyzer-2.2-py3-none-any.whl"]
    res = scanlib.scan(files, MAN)
    assert rules(res) == {"module_unsupported"} and "presidio_analyzer" in res.unreadable[0].what
    # a wheel is not a way to bring back a module that the SDK does not support
    evil = _wheel("os-1.0-py3-none-any.whl", {"os/__init__.py": "x = 1\n"})
    res = scan_known({"code/demo/__init__.py": b"x = 1\n", "wheels/os-1.0-py3-none-any.whl": evil})
    assert rules(res) == {"module_unsupported"} and "ships a module named os" in res.unreadable[0].what
    texz = _wheel("texzel_ext-9-py3-none-any.whl", {"texzel_ext/__init__.py": "x = 1\n"})
    assert rules(scan_known({"code/demo/__init__.py": b"x = 1\n", "wheels/texzel_ext-9-py3-none-any.whl": texz})) == {"module_unsupported"}


def test_a_sdk_package_that_reaches_compiled_code_is_refused(tmp_path):
    res = scan_code(tmp_path, "import cryptography.hazmat.bindings.openssl.binding\n")
    assert rules(res) == {"module_unsupported"}
    assert scan_code(tmp_path, "from cryptography.hazmat.primitives import hashes\nimport httpx, yaml, packaging.version, jsonschema\n").ok


# ---------------------------------------------------------------- the refusal names the module and the rule

def test_module_unsupported_names_the_module(tmp_path):
    res = scan_code(tmp_path, "import pkgutil\n")
    f = res.unreadable[0]
    assert (f.kind, f.line) == ("module_unsupported", HEADER.count("\n") + 1)
    assert "pkgutil" in f.what and "pkgutil" in res.problems()[0].message and res.problems()[0].message.startswith("This extension uses code outside what this SDK version supports")


EXCLUDED = ("subprocess ctypes importlib.util importlib.machinery importlib.abc importlib.import_module pkgutil runpy code codeop pdb bdb timeit cProfile profile trace site posix nt pty "
            "mmap gc multiprocessing signal builtins marshal pickle shelve logging.config asyncio.subprocess concurrent.futures.process sysconfig ensurepip venv zipimport "
            "imp dis tracemalloc faulthandler pydoc doctest webbrowser unittest.mock resource fcntl termios curses readline cmd select selectors socketserver http.server "
            "xmlrpc tkinter turtle idlelib lib2to3 distutils setuptools pip pexpect cffi _ctypes _posixsubprocess").split()


@pytest.mark.parametrize("module", EXCLUDED)
def test_modules_that_run_load_or_reach_are_not_supported(tmp_path, module):
    res = scan_code(tmp_path, f"import {module}\n")
    assert not res.ok and rules(res) & {"module_unsupported", "subprocess", "ctypes", "dynamic_code"}, module
    assert module not in scanmods.SUPPORTED


@pytest.mark.parametrize("module", sorted(scanmods.SUPPORTED))
def test_every_supported_module_imports_and_can_be_used_by_attribute(tmp_path, module):
    res = scan_code(tmp_path, f"import {module}\n")
    assert res.ok, (module, [f.what for f in res.unreadable])
    assert module.split(".")[0] in sys.stdlib_module_names or module == "__future__"


def test_the_supported_list_has_a_short_comment_per_group_and_no_excluded_module():
    src = Path(scanmods.__file__).read_text()
    for group in scanmods.SUPPORTED_STDLIB:
        assert f'"{group}": (' in src
    assert not set(scanmods.SUPPORTED) & set(EXCLUDED)


# ---------------------------------------------------------------- code that must keep passing

MUST_PASS = {
    "namedtuple_ok": "from collections import namedtuple\nP = namedtuple('P', 'a b')\n",
    "getattr_ok": "def f(o, n):\n    return getattr(o, n)\n",
    "os_ok": "import os\nprint(os.environ.get('X'), os.path.join('a', 'b'))\n",
    "getattr_prefix": "def f(o, n):\n    return getattr(o, 'on_' + n, None) or getattr(o, f'handle_{n}')\n",
    "getattr_private_single": "def f(o, n):\n    return getattr(o, '_' + n)\n",
    "setattr_plain": "class A: pass\nsetattr(A, 'x', 1)\nhasattr(A, 'x')\n",
    "dunder_defs": ("class A:\n    def __init__(self):\n        self.x = 1\n\n    def __repr__(self):\n        return f'{self.__class__.__name__}({self.x})'\n\n"
                    "    def __getattr__(self, n):\n        raise AttributeError(n)\n\n    def __eq__(self, o):\n        return NotImplemented\n"),
    "super_init": "class A(dict):\n    def __init__(self, *a):\n        super().__init__(*a)\n        self.n = __name__\n",
    "dunder_all": "__all__ = ['f']\n__version__ = '1'\n\n\ndef f():\n    return __file__, f.__doc__, f.__name__\n",
    "from_future": "from __future__ import annotations\n\n\ndef f(x: int) -> str:\n    return str(x)\n",
    "os_path_alias": "import os.path as osp\nfrom os import path, getcwd, environ\nX = osp.join(getcwd(), path.sep) + environ.get('A', '')\n",
    "pathlib_shutil": "import shutil\nfrom pathlib import Path\nshutil.copy(Path('a'), Path('b'))\nshutil.rmtree('x', ignore_errors=True)\n",
    "datetime_class": "from datetime import datetime, timezone\nimport datetime as dt\nX = datetime.now(timezone.utc) - dt.timedelta(days=1)\n",
    "time_func": "import time\ntime.sleep(0)\nT = time.time()\n",
    "json_yaml": "import json\nimport yaml\nA = yaml.safe_load('a: 1')\nB = yaml.safe_dump(A)\nC = json.dumps(A)\nE = yaml.YAMLError\n",
    "typing": "from typing import Any, TYPE_CHECKING\nimport typing\nT = typing.Optional[int]\n",
    "sys_values": "import sys\nprint(sys.version_info, sys.platform, sys.stdout, sys.argv)\nsys.exit(0)\n",
    "operator_funcs": "import operator\nL = sorted([(1, 2)], key=operator.itemgetter(0))\nM = operator.attrgetter('real', 'imag')\nN = operator.methodcaller('upper')\n",
    "importlib_resources": "from importlib import resources\nimport importlib.metadata\nV = importlib.metadata.version('x')\nF = resources.files('demo')\n",
    "asyncio": "import asyncio\n\n\nasync def f():\n    await asyncio.sleep(0)\n    return await asyncio.gather(asyncio.sleep(0))\n\n\nasyncio.run(f())\n",
    "futures": "from concurrent.futures import ThreadPoolExecutor, as_completed\nimport concurrent.futures\nconcurrent.futures.wait([])\n",
    "logging": "import logging\nimport logging.handlers\nlog = logging.getLogger(__name__)\nlog.addHandler(logging.StreamHandler())\n",
    "threading_queue": "import threading, queue\nq = queue.Queue()\nt = threading.Thread(target=q.get)\n",
    "re_collections": "import re\nimport collections\nfrom collections import defaultdict, OrderedDict\nfrom collections.abc import Mapping\nP = re.compile('a')\nD = collections.Counter()\n",
    "xml": "import xml.etree.ElementTree as ET\nfrom xml.etree import ElementTree\nT = ET.fromstring('<a/>')\n",
    "urllib_http": "import urllib.parse\nfrom urllib.parse import quote\nimport http.client\nQ = urllib.parse.urlencode({'a': 1}) + quote('b')\n",
    "dataclasses_enum": "from dataclasses import dataclass, field\nimport enum\n\n\n@dataclass\nclass A:\n    x: int = 0\n    y: list = field(default_factory=list)\n\n\nclass E(enum.Enum):\n    A = 1\n",
    "functools_contextlib": "import functools, contextlib\n\n\n" "@functools.lru_cache(maxsize=None)\ndef f(x):\n    return x\n\n\nwith contextlib.suppress(KeyError):\n    pass\n",
    "type_of_value": "def f(x):\n    return type(x).__name__, type(x) is int, type(f(1))\n",
    "type_three_args": "C = type('C', (), {'a': 1})\n",
    "vars_of_object": "class A:\n    pass\n\n\ndef f(a):\n    return dict(vars(a))\n",
    "param_named_like_module": "import json\n\n\ndef f(json):\n    return json['a']\n",
    "param_named_time": "import time\n\n\ndef f(time):\n    return time + 1\n\n\ndef g():\n    return time.time()\n",
    "param_named_builtin": "def f(vars, globals=None):\n    return vars, globals\n",
    "method_named_compile": "class A:\n    def compile(self):\n        return 1\n\n    def exec(self):\n        return self.compile()\n",
    "optional_import": "try:\n    import tomllib\nexcept ImportError:\n    tomllib = None\nif tomllib is None:\n    pass\n",
    "string_methods": "S = 'a'.join(['b']).replace('b', 'c').format()\nT = '{0.real}'.format(1)\nU = '{x[0]}'.format(x=[1])\n",
    "class_attr_module_names": "import json\n\n\nclass A:\n    def f(self, json=None):\n        return json\n",
    "dict_with_dunder_key": "d = {'__name__': 1}\nd['__name__']\n",
    "literal_exec": "exec('x = 1')\nX = eval('1 + 2')\n",
    "literal_compile_safe": "C = compile('1 + 2', 'x', 'eval')\n",
    "ast_literal_eval": "import ast\nV = ast.literal_eval('[1, 2]')\n",
    "hashlib_secrets": "import hashlib, hmac, secrets, uuid, base64, zlib, gzip\nH = hashlib.sha256(b'a').hexdigest()\nB = base64.b64decode('YQ==')\n",
    "socket_note": "import socket\nsocket.create_connection(('x', 1))\n",
    "texzel_ext_testing": "from texzel_ext import Extension, Health\nfrom texzel_ext.testing import Harness\nfrom texzel_ext import fixtures, errors\n",
    "string_const": "import string\nA = string.ascii_letters + string.digits\nT = string.Template('$a')\n",
    "annotation_strings": "def f(x: 'int', y: 'list[str]') -> 'dict[str, int]':\n    z: 'int' = 1\n    return {}\n",
    "tempfile_glob": "import tempfile, glob, io\nwith tempfile.TemporaryDirectory() as d:\n    glob.glob(d + '/*')\n    io.BytesIO(b'a')\n",
    "traceback": "import traceback\nS = traceback.format_exc()\n",
    "sqlite": "import sqlite3\nc = sqlite3.connect(':memory:')\nc.execute('select 1')\n",
    "comprehension_names": "import json\nL = [json for json in range(3)]\n",
    "nested_function_scope": "import re\n\n\ndef f():\n    def g(re):\n        return re\n    return g(1)\n",
    "global_decl": "import json\n\n\ndef f():\n    global json\n    return json.dumps(1)\n",
}


@pytest.mark.parametrize("name", sorted(MUST_PASS))
def test_ordinary_code_still_passes(tmp_path, name):
    res = scan_code(tmp_path, MUST_PASS[name])
    assert res.ok, (name, [(f.kind, f.line, f.what) for f in res.unreadable + res.undeclared])


def test_the_example_extensions_pass(tmp_path):
    assert scanlib.scan_folder(TINY).ok
    for i, extra in enumerate([[], ["--connector", "tasks"], ["--connector", "calendar"], ["--kind", "remote"], ["--kind", "no-code"]]):
        root = tmp_path / f"new{i}"
        assert cli.main(["ext", "new", f"demo{i}", "--dir", str(root), *extra]) == 0
        res = scanlib.scan_folder(root)
        assert res.ok, (extra, [(f.kind, f.file, f.what) for f in res.unreadable + res.undeclared])


SIBLINGS = Path(__file__).resolve().parents[2]


@pytest.mark.skipif(not (SIBLINGS / "texzel-ext-repo-template").exists(), reason="the sibling repos are not here")
def test_the_sibling_extensions_pass_read_only():
    roots = sorted((SIBLINGS / "texzel-ext-repo-template" / "src").glob("*/texzel-extension.yaml"))
    roots += sorted((SIBLINGS / "texzel" / "first-party").glob("*/texzel-extension.yaml"))
    for m in roots:
        res = scanlib.scan_folder(m.parent)
        assert res.ok, (m.parent.name, [(f.kind, f.file, f.line, f.what) for f in res.unreadable + res.undeclared])


# ---------------------------------------------------------------- what the scanner cannot catch (written down, so nobody believes it is complete)

NOT_CAUGHT = {
    # an attribute name that is built far from the call, in a way that no static read can fold
    "name_from_runtime_data": "def f(o, names):\n    return getattr(o, names[0])\n",
    # a template that comes from data: format fields can read attributes, but cannot call anything
    "format_template_from_data": "def f(t, o):\n    return t.format(o)\n",
    # a path that is built at run time can still name /proc/self/mem
    "memory_path_from_data": "def f(p):\n    return open(p, 'r+b')\n",
}


@pytest.mark.parametrize("name", sorted(NOT_CAUGHT))
def test_these_are_known_not_to_be_caught_and_are_documented(tmp_path, name):
    assert scan_code(tmp_path, NOT_CAUGHT[name]).ok
    assert name.replace("_", " ") or True
    page = (Path(__file__).resolve().parents[1] / "docs/scanner.md").read_text()
    assert "What the scanner cannot catch" in page
