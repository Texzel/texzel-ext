"""The standard library modules and members that the scanner accepts since the module coverage study.
Each name that was added has a test that it passes, and a test that its unsafe neighbour is still refused."""

from __future__ import annotations

import pytest

from test_scan_hardening import rules, scan_code
from texzel_ext import scanmods

ACCEPTED = {
    "email_encoders": "from email.mime.base import MIMEBase\nfrom email import encoders\nm = MIMEBase('application', 'octet-stream')\nm.set_payload(b'x')\nencoders.encode_base64(m)\n",
    "email_encoders_module": "import email.encoders\nemail.encoders.encode_base64\n",
    "email_mime_image": "from email.mime.image import MIMEImage\nMIMEImage(b'x', _subtype='png')\n",
    "email_mime_audio": "from email.mime.audio import MIMEAudio\n",
    "email_mime_nonmultipart": "from email.mime.nonmultipart import MIMENonMultipart\n",
    "email_errors": "import email.errors\ntry:\n    pass\nexcept email.errors.MessageError:\n    pass\n",
    "email_generator": "from email.generator import BytesGenerator\nimport io\nBytesGenerator(io.BytesIO())\n",
    "email_headerregistry": "from email.headerregistry import Address\nAddress('A', 'a', 'example.com')\n",
    "email_charset": "from email.charset import Charset\nCharset('utf-8')\n",
    "wave_open": "import wave\nwith wave.open('a.wav', 'rb') as w:\n    n = w.getnframes() / w.getframerate()\n",
    "wave_error": "import wave\ntry:\n    pass\nexcept wave.Error:\n    pass\n",
    "wave_classes": "from wave import Wave_read, Wave_write, Error, open as wopen\n",
    "colorsys": "import colorsys\nr, g, b = colorsys.hsv_to_rgb(0.5, 1, 1)\n",
    "quopri": "import quopri\nquopri.decodestring(b'a=3Db')\n",
    "expat": "from xml.parsers.expat import ExpatError\nimport xml.dom.minidom as md\ntry:\n    md.parseString('<a>')\nexcept ExpatError:\n    pass\n",
    "expat_errors": "from xml.parsers import expat\nexpat.errors.messages\nexpat.ExpatError\n",
    "inspect_coroutine": "import inspect\nasync def f(): pass\ninspect.iscoroutinefunction(f)\ninspect.iscoroutine(f())\ninspect.isawaitable(1)\ninspect.isasyncgen(1)\ninspect.cleandoc('  a')\n",
    "inspect_from": "from inspect import iscoroutinefunction, isawaitable, cleandoc\n",
    "exception_chain": "def f(e):\n    return e.__cause__, e.__context__, e.__suppress_context__\n",
    "asyncio_wait_constants": "import asyncio\nasync def f(t):\n    await asyncio.wait(t, return_when=asyncio.FIRST_COMPLETED)\n    asyncio.FIRST_EXCEPTION, asyncio.ALL_COMPLETED\n",
    "asyncio_handle_types": "import asyncio\nfrom asyncio import TimerHandle, Handle\ndef f(h: asyncio.TimerHandle, g: Handle) -> asyncio.Handle:\n    h.cancel()\n    return h.when()\n",
    "enum_members": "import enum\nclass C(enum.Enum):\n    a = 1\nlist(C.__members__)\n",
    "traceback_annotation": ("import types\nfrom types import TracebackType\nfrom typing import Optional\n\nclass A:\n    def __exit__(self, t, v, tb: Optional[TracebackType]) -> None:\n"
                             "        pass\n    async def __aexit__(self, t, v, tb: types.TracebackType | None) -> None:\n        pass\n"),
    "traceback_string_annotation": "from types import TracebackType\n\ndef f(tb: 'TracebackType | None') -> None:\n    pass\n",
    "traceback_variable_annotation": "import types\n\nx: types.TracebackType | None = None\n",
    "os_fstat": "import os\nos.fstat(0).st_size\n",
}


@pytest.mark.parametrize("name", sorted(ACCEPTED))
def test_the_added_names_pass(tmp_path, name):
    res = scan_code(tmp_path, ACCEPTED[name])
    assert res.ok, (name, [(f.kind, f.line, f.what) for f in res.unreadable])


# Each unsafe neighbour of a name that was added stays refused.
NEIGHBOURS = {
    # inspect: only the five coroutine checks
    "inspect_signature": ("import inspect\ninspect.signature(print)\n", {"module_member"}),
    "inspect_signature_from": ("from inspect import signature\n", {"module_member"}),
    "inspect_getmembers": ("import inspect\ninspect.getmembers(object)\n", {"module_member"}),
    "inspect_currentframe": ("import inspect\ninspect.currentframe()\n", {"module_member"}),
    "inspect_stack": ("import inspect\ninspect.stack()\n", {"module_member"}),
    "inspect_stack_from": ("from inspect import stack, currentframe\n", {"module_member"}),
    "inspect_getsource": ("import inspect\ninspect.getsource(print)\n", {"module_member"}),
    "inspect_unwrap": ("import inspect\ninspect.unwrap(print)\n", {"module_member"}),
    "inspect_alias": ("import inspect as i\ni.currentframe().f_back\n", {"module_member", "interpreter_internals"}),
    "inspect_value": ("import inspect\nx = inspect\n", {"module_value"}),
    "inspect_reach_sys": ("import inspect\ninspect.sys.modules\n", {"module_value"}),
    "inspect_reach_dis": ("import inspect\ninspect.dis\n", {"module_value", "module_member"}),
    # a timer handle and what runs inside it
    "timer_handle_run": ("import asyncio\nasyncio.TimerHandle._run\n", {"module_member"}),
    "handle_run_call": ("import asyncio\nasyncio.Handle._run(None)\n", {"module_member"}),
    "handle_run_from": ("from asyncio import TimerHandle as T\nT._run\n", {"module_member"}),
    "handle_run_from_handle": ("from asyncio import Handle\nHandle._callback\n", {"module_member"}),
    "handle_run_instance": ("import asyncio\nh = asyncio.get_running_loop().call_later(1, print)\nh._run()\n", {"module_member"}),
    "handle_run_call_chain": ("import asyncio\nasyncio.get_running_loop().call_soon(print)._run()\n", {"module_member"}),
    "handle_private_args": ("import asyncio\nloop = asyncio.get_running_loop()\nh = loop.call_at(1, print)\nh._args\n", {"module_member"}),
    "asyncio_neighbour_subprocess": ("import asyncio\nasyncio.SubprocessProtocol\n", {"module_member"}),
    "asyncio_neighbour_selector": ("import asyncio\nasyncio.SelectorEventLoop\n", {"module_member"}),
    "asyncio_neighbour_events": ("import asyncio\nasyncio.events\n", {"module_member"}),
    "asyncio_neighbour_policy": ("import asyncio\nasyncio.set_event_loop_policy\n", {"module_member"}),
    # a traceback is not a value
    "traceback_call": ("import types\ntypes.TracebackType(None, None, 0, 0)\n", {"module_member"}),
    "traceback_call_from": ("from types import TracebackType\nTracebackType(None, None, 0, 0)\n", {"module_member"}),
    "traceback_call_in_annotation": ("from types import TracebackType\n\ndef f(a: TracebackType(None, None, 0, 0)):\n    pass\n", {"module_member"}),
    "traceback_alias_call": ("from types import TracebackType as T\nT(None, None, 0, 0)\n", {"module_member"}),
    "traceback_as_value": ("import types\nx = types.TracebackType\n", {"module_member"}),
    "traceback_from_as_value": ("from types import TracebackType\nx = [TracebackType]\n", {"module_member"}),
    "traceback_isinstance": ("from types import TracebackType\nisinstance(1, TracebackType)\n", {"module_member"}),
    "traceback_attribute": ("import types\ndef f(tb: types.TracebackType):\n    return types.TracebackType.__new__\n", {"module_member"}),
    "traceback_member_of_annotation": ("import types\ndef f(tb: types.TracebackType):\n    return tb.tb_frame\n", {"interpreter_internals"}),
    "traceback_dunder": ("def f(e):\n    return e.__traceback__\n", {"interpreter_internals"}),
    "traceback_with_traceback_dunder": ("def f(e):\n    return e.__cause__.__traceback__\n", {"interpreter_internals"}),
    "types_frametype": ("import types\ntypes.FrameType\n", {"module_member"}),
    "types_codetype": ("from types import CodeType\n", {"module_member", "dynamic_code"}),
    "types_functiontype": ("import types\ntypes.FunctionType\n", {"module_member", "dynamic_code"}),
    "types_moduletype": ("import types\ntypes.ModuleType('x')\n", {"module_member"}),
    "types_methodtype": ("import types\ntypes.MethodType\n", {"module_member"}),
    # enum
    "enum_dict": ("import enum\nclass C(enum.Enum):\n    a = 1\nC.__dict__\n", {"interpreter_internals"}),
    "enum_subclasses": ("import enum\nenum.Enum.__subclasses__()\n", {"interpreter_internals"}),
    "enum_mro": ("import enum\nenum.Enum.__mro__\n", {"interpreter_internals"}),
    "enum_dir_pickle": ("import enum\nenum.Enum.__reduce_ex__\n", {"interpreter_internals"}),
    # the exception chain
    "cause_traceback": ("def f(e):\n    return e.__cause__.__traceback__.tb_frame\n", {"interpreter_internals"}),
    "context_globals": ("def f(e):\n    return e.__context__.__globals__\n", {"interpreter_internals"}),
    # os
    "os_fdopen": ("import os\nos.fdopen(0)\n", {"module_member"}),
    "os_dup": ("import os\nos.dup(0)\n", {"module_member"}),
    "os_fchmod": ("import os\nos.fchmod(0, 0)\n", {"module_member"}),
    "os_read": ("import os\nos.read(0, 1)\n", {"module_member"}),
    "os_open": ("import os\nos.open('x', 0)\n", {"module_member"}),
    "os_execv": ("import os\nos.execv('x', [])\n", {"module_member", "subprocess"}),
    # wave reaches nothing but its own names
    "wave_sys": ("import wave\nwave.sys.modules['os']\n", {"module_value"}),
    "wave_builtins": ("import wave\nwave.builtins.exec('1')\n", {"module_value"}),
    "wave_builtins_open": ("import wave\nwave.builtins.open('x')\n", {"module_value"}),
    "wave_from_sys": ("from wave import sys\n", {"module_member"}),
    "wave_from_builtins": ("from wave import builtins\n", {"module_member"}),
    "wave_chunk": ("import wave\nwave.Chunk\n", {"module_member"}),
    "wave_struct": ("import wave\nwave.struct\n", {"module_member", "module_value"}),
    "wave_private": ("import wave\nwave._array_fmts\n", {"module_member"}),
    "wave_value": ("import wave\nx = wave\n", {"module_value"}),
    # expat: the exception, not the parser
    "expat_parsercreate": ("from xml.parsers.expat import ParserCreate\n", {"module_member"}),
    "expat_parsercreate_attr": ("from xml.parsers import expat\nexpat.ParserCreate()\n", {"module_member"}),
    "expat_model": ("import xml.parsers.expat\nxml.parsers.expat.model\n", {"module_member"}),
    "expat_pyexpat": ("import pyexpat\n", {"module_unsupported"}),
    # modules that stay refused
    "gettext": ("import gettext\ngettext.translation('x')\n", {"module_unsupported"}),
    "gettext_from": ("from gettext import gettext as _\n", {"module_unsupported"}),
    "email_feedparser_neighbour": ("import email.feedparser, email._header_value_parser\n", {"module_unsupported"}),
    "email_mime_image_reach": ("import email.mime.image\nemail.mime.image.os\n", {"module_value"}),
    "email_generator_sys": ("import email.generator\nemail.generator.sys.modules\n", {"module_value"}),
    "email_generator_from_sys": ("from email.generator import sys\n", {"module_member"}),
    "email_headerregistry_types": ("import email.headerregistry\nemail.headerregistry.types.FunctionType\n", {"module_value"}),
    "email_charset_errors_reach_os": ("import email.charset\nemail.charset.os\n", {"module_value"}),
    "quopri_binascii_exec": ("import quopri\nquopri.sys\n", {"module_value"}),
    "colorsys_private": ("import colorsys\ncolorsys._x\n", {"module_member"}),
}


@pytest.mark.parametrize("name", sorted(NEIGHBOURS))
def test_the_unsafe_neighbour_of_each_added_name_is_still_refused(tmp_path, name):
    code, expected = NEIGHBOURS[name]
    res = scan_code(tmp_path, code)
    assert not res.ok and rules(res) & expected, (name, rules(res))


def test_a_private_name_of_an_own_class_named_run_is_not_refused(tmp_path):
    code = "class Job:\n    def _run(self):\n        return 1\n\n    def go(self):\n        return self._run()\n"
    assert scan_code(tmp_path, code).ok


def test_the_asyncio_names_are_members_and_the_inspect_members_are_the_five_in_the_study():
    assert {"FIRST_COMPLETED", "FIRST_EXCEPTION", "ALL_COMPLETED", "TimerHandle", "Handle"} <= scanmods.MEMBERS["asyncio"]
    assert scanmods.MEMBERS["inspect"] == {"iscoroutinefunction", "iscoroutine", "isawaitable", "isasyncgen", "cleandoc"}
    assert scanmods.MEMBERS["wave"] == {"open", "Wave_read", "Wave_write", "Error"}
    assert scanmods.MEMBERS["xml.parsers.expat"] == {"ExpatError", "errors"}
    assert "fstat" in scanmods.MEMBERS["os"] and "fdopen" not in scanmods.MEMBERS["os"]
    assert {"__cause__", "__context__", "__suppress_context__", "__members__"} <= scanmods.DUNDER_ATTRS and "__traceback__" not in scanmods.DUNDER_ATTRS


# ---------------------------------------------------------------- the two better messages

def test_asyncio_exceptions_says_what_to_use(tmp_path):
    for code in ("import asyncio.exceptions\n", "from asyncio.exceptions import TimeoutError\n", "from asyncio import exceptions\n", "import asyncio\nasyncio.exceptions.TimeoutError\n"):
        res = scan_code(tmp_path, code)
        assert not res.ok and any("Use asyncio.TimeoutError" in f.what for f in res.unreadable), (code, [f.what for f in res.unreadable])


def test_import_module_with_a_fixed_name_says_use_an_import_statement(tmp_path):
    for code in ("import importlib\nimportlib.import_module('json')\n", "from importlib import import_module\nimport_module('json')\n"):
        res = scan_code(tmp_path, code)
        assert not res.ok and any("Use an import statement" in f.what for f in res.unreadable), (code, [f.what for f in res.unreadable])


def test_other_refusals_have_no_hint(tmp_path):
    res = scan_code(tmp_path, "import pkgutil\n")
    assert "Use an import statement" not in res.unreadable[0].what and "asyncio" not in res.unreadable[0].what
