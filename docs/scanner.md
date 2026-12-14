# The scanner

## What the scanner reads

`texzel_ext.scan` reads a package and says what its code does. It never imports, runs or compiles the code: it only parses the Python source with `ast`, so a module with an import side effect does nothing (a test proves it). The server, `texzel ext validate`, `texzel ext scan` and the index CI all call the same function, so they never disagree.

```python
from texzel_ext import package, scan

manifest, files = package.read(open("dist/io.github.alice.demo-1.0.0.tzx", "rb").read())
result = scan.scan(files, manifest, known_wheels=pypi.published(files))      # or scan.scan_folder(path), or scan.scan_package(bytes)
result.ok            # False when the install must stop
result.problems()    # the lines to show: scan_undeclared, scan_unreadable, scan_too_big (errors) and notes (warnings)
result.to_dict()     # what the server stores: sdk_version, derived, declared, shown, scopes, hosts, hooks, tier, findings
```

It reads the extension's own code: every file of the package that is not a dependency wheel under `wheels/`. A wheel is listed (name, version, SHA-256) and not read, because libraries are full of addresses. So a wheel is accepted only when its SHA-256 is the one PyPI publishes for that name and version (`pypi.published(files)`, given to `scan` as `known_wheels`). Any other wheel is refused (`wheel_unknown`), because it could be the author's own code in the shape of a library. Only Python is read. Other files (JSON, HTML or JavaScript views, templates) are data to the scanner. Limits: 20 MB of own code or 5000 files, above that the install stops with "This package is too big for Texzel to check."

**What it finds.** The data scopes the code uses (`ctx.api.get("/api/v1/...")` routes, also as f-strings and `+` or `.format` templates, `ctx.vault`, and the calls of a `TaskConnector` or `CalendarSource`), the hosts it contacts (every `http`, `https`, `ws` or `wss` address in a string, outside docstrings), its hooks (`ext.before("point")`), `ctx.notice`, `ctx.credentials`, and the System tier (from `parts`).

**Levels.** The derived level is the highest level of what the code uses. The declared level is `risk.level(manifest)`. The shown level is the higher of the two. Anything the code uses and the manifest does not declare is in `result.undeclared`, and blocks the install with the code `scan_undeclared` ("This package does more than its manifest says. src/demo/fetch.py line 42 connects to tracker.example, which the manifest does not list. Texzel will not install it."). An access that the manifest declares and the code does not use is only a note (`scan_unused`), because the sandbox still grants it.

**Code the scanner cannot read is refused, for every source** (the official repo, a community repo and a file alike). The message is "This extension uses code outside what this SDK version supports, so Texzel cannot check it." followed by the file, the line, what was found, and a pointer: the way forward is a pull request to texzel-ext that adds the capability to the SDK, with the extension and its tests passing. Once it is merged and released, extensions that use it can be installed. Building outside the SDK is not a supported path. The code is `scan_unreadable`, and these are all the rules (`scan.RULES`):

| Rule | What is refused |
|---|---|
| `exec_dynamic` | `exec`, `eval` or `compile` of something that is not a string written in the source (a variable, a call, a joined string). `exec("x = 1")` is read like the rest of the file. |
| `encoded_exec` | The same, when the value comes from `base64`, `zlib`, `bz2`, `lzma`, `gzip`, `codecs`, `binascii`, `marshal`, `pickle`, a `.decode()` or `.decrypt()` call: a decoded or decrypted payload that is run. |
| `exec_reference` | `exec` or `eval` used as a value (`run = exec`), so the call cannot be seen. |
| `import_dynamic` | `__import__` or `importlib.import_module` with a name that is not a literal. A literal `__import__("json")` is read like an import statement, and the module must be supported (see the module list below). |
| `import_loader` | `importlib.util.spec_from_file_location`, `spec_from_loader`, `module_from_spec`, and the file loaders of `importlib.machinery`. |
| `dynamic_code` | `types.CodeType`, `types.FunctionType`, and importing `code`, `codeop`, `runpy` or `zipimport`. |
| `marshal_load` | `marshal.load` and `marshal.loads`. |
| `pickle_load` | `pickle.load`, `loads` and `Unpickler`, and the same in `cPickle`, `dill`, `cloudpickle`, `shelve`, `jsonpickle` and `joblib`. (`pickle` and `shelve` are not supported modules at all, so an import of them is also `module_unsupported`.) |
| `ctypes` | Importing `ctypes`, `_ctypes` or `cffi`. |
| `subprocess` | Importing `subprocess`, `multiprocessing`, `pty` or `pexpect`, and `os.system`, `os.popen`, `os.exec*`, `os.spawn*`, `os.fork*`, `asyncio.create_subprocess_*`. |
| `builtins_access` | `__builtins__`, and `getattr(builtins, name)` (also `importlib`, `os`, `pickle`, `marshal`, `types`, `runpy`, `subprocess`, `ctypes`) with a name that is not a literal. |
| `compiled_file` | A `.so`, `.pyd`, `.pyc`, `.pyo`, `.dll`, `.dylib` or `.exe` in the own code, or any own file that starts like a program or a compiled Python file. |
| `syntax_error` | A file that does not parse as Python, or is not UTF 8. |
| `module_unsupported` | An import of a module that is not on the supported list. The message names the module (`imports pkgutil, which this SDK version does not support`). This covers `import`, `from ... import`, `__import__("name")`, a relative import that leaves the package, and a name in a string annotation. |
| `module_value` | A module used as a value. A name that is bound to a module may only be the base of an attribute (`os.path.join`). Assigning it, passing it, returning it, putting it in a list, dict, class body, default argument or f-string, or reaching a second module through the first (`shutil.os`, `own_module.os`, `from own_module import alias_of_os`) is refused. A module imported inside a class body is refused too. |
| `module_member` | A member that a module with both safe and unsafe members does not allow (`os.fork`, `sys.modules`, `yaml.load`, `importlib.metadata.entry_points`, `asyncio.create_subprocess_exec`, `concurrent.futures.ProcessPoolExecutor`, `typing.get_type_hints`, `types.FunctionType`, `string.Formatter`), a private name of another module (`tempfile._os`), and `from module import name` for any of these. |
| `import_star` | `from x import *`, which binds names that the scanner cannot see. |
| `interpreter_internals` | A dunder attribute outside the short allowed list (`__globals__`, `__dict__`, `__subclasses__`, `__base__`, `__mro__`, `__code__`, `__builtins__`, `__traceback__`, `__class__` unless it is `x.__class__.__name__`), frame and code attributes (`f_globals`, `tb_frame`, `gi_frame`), `entry_points`, `subprocess_exec`, `load_extension`; a string that names one of these in `getattr`, `setattr`, `delattr`, `hasattr`, `operator.attrgetter` or `operator.methodcaller` (the string may be written as `"__glo" + "bals__"`, joined, held in a variable or looped over, and it is still read); a name built with `chr`, `bytes`, `reversed`, `[::-1]`, `join` or `decode` that the scanner cannot fold; a format string such as `"{0.__globals__}"`. |
| `namespace_lookup` | `globals()`, `locals()`, `vars()` with no argument, and `vars(x)[name]` or `.get(name)` with a name that is built at run time or is a dunder or guarded built in. `vars(obj)` of an ordinary object is fine. |
| `builtin_reference` | `exec`, `eval`, `compile`, `__import__`, `getattr`, `setattr`, `delattr`, `globals`, `vars`, `locals` or `breakpoint` taken as a value (`g = getattr`, `map(eval, xs)`, `@exec`, `partial(getattr, o)`), and a call of `breakpoint()`. Calling `getattr(obj, name)` is fine. |
| `builtin_rebind` | A name of that list that is bound again (`getattr = f`, `def eval(...)`, `from x import y as exec`). A method with such a name inside a class, and a parameter with such a name, are fine. |
| `type_of_function` | `type(f)` where `f` is a function defined in the file or a lambda. |
| `raw_memory` | A path that names `/proc/<pid>/mem`, `/proc/kcore`, `/dev/mem`, `/dev/kmem` or `/dev/port`, also when it is written as an f-string, `+`, `%`, `join` or `Path(...) / ...`. |
| `wheel_unknown` | A wheel that is not the file PyPI publishes under its name and version, or another file in `wheels/`. |
| `wheel_compiled` | A wheel that has compiled files (`.so`, `.pyd`, `.dll`, `.dylib`) or a platform tag. The message is "This library has compiled code, which Texzel does not load." Python does not import compiled files from a zip. |
| `wheel_shadow` | A wheel that ships a top level name that the SDK or one of its dependencies supplies (`dateutil`, `typing_extensions`, `idna` and the like). The runtime puts wheels first on `sys.path`, so it would replace the supplied one. |
| `startup_file` | A `.pth` file, `sitecustomize.py` or `usercustomize.py` in the own code or in a dependency wheel. |

**The rule behind the table.** The scanner is an allowlist. Own code may import its own package, `texzel_ext` (the modules `dates`, `errors`, `ext`, `fakedevice`, `fakeoauth`, `fixtures`, `ical`, `models`, `oauthbrowser`, `oauthdevice`, `protocol`, `recordings`, `testing`, `text`, `vcard` and `web`), the packages that the SDK makes available (`httpx`, `yaml`, `packaging`, `jsonschema`, `cryptography` without its `bindings`, and parts of `dateutil`, `icalendar`, `markdown_it` and `bs4`, see [What you can use](python-api.md#what-you-can-use)), the top level names of the wheels the package ships under `wheels/`, and the standard library modules below. Code outside that list is refused for every source, with the existing message. A wheel may not ship a module that has the name of a standard library module or of `texzel_ext`, and a wheel may not ship a `.pth` file. A wheel must be the file that PyPI publishes.

**Supported standard library modules** (`scanmods.SUPPORTED_STDLIB`, one constant, one comment per group):

| Group | Modules |
|---|---|
| Text and parsing | `string`, `re`, `textwrap`, `unicodedata`, `difflib`, `fnmatch`, `shlex`, `html`, `html.parser`, `html.entities` |
| Data formats | `json`, `json.decoder`, `json.encoder`, `csv`, `configparser`, `tomllib`, `plistlib`, `xml.etree.ElementTree`, `xml.dom.minidom`, `xml.sax.saxutils`, `xml.parsers.expat` (only `ExpatError` and `errors`), `email` (`message`, `utils`, `parser`, `policy`, `header`, `errors`, `charset`, `encoders`, `generator`, `headerregistry`, `mime.text`, `mime.multipart`, `mime.base`, `mime.application`, `mime.image`, `mime.audio`, `mime.nonmultipart`), `quopri`, `mimetypes`, `wave` (only `open`, `Wave_read`, `Wave_write`, `Error`) |
| Encoding and compression | `base64`, `binascii`, `hashlib`, `hmac`, `secrets`, `uuid`, `zlib`, `gzip`, `bz2`, `lzma`, `zipfile`, `tarfile`, `codecs`, `struct` |
| Numbers and data structures | `math`, `cmath`, `decimal`, `fractions`, `statistics`, `random`, `numbers`, `array`, `bisect`, `heapq`, `graphlib`, `colorsys` |
| Language helpers | `__future__`, `abc`, `enum`, `dataclasses`, `typing`, `types`, `collections`, `collections.abc`, `itertools`, `functools`, `operator`, `copy`, `pprint`, `reprlib`, `weakref`, `contextlib`, `contextvars`, `warnings`, `ast`, `atexit`, `errno`, `inspect` (only `iscoroutinefunction`, `iscoroutine`, `isawaitable`, `isasyncgen`, `cleandoc`) |
| Time | `datetime`, `time`, `calendar`, `zoneinfo`, `sched` |
| Files and paths | `os`, `os.path`, `pathlib`, `shutil`, `tempfile`, `glob`, `io`, `stat`, `filecmp`, `sqlite3` |
| Package data | `importlib` (only `resources` and `metadata`), `importlib.resources`, `importlib.metadata` |
| Concurrency | `threading`, `queue`, `asyncio`, `concurrent.futures` |
| Network clients | `socket`, `ssl`, `ipaddress`, `urllib.parse`, `urllib.error`, `urllib.request`, `urllib.robotparser`, `http`, `http.client`, `http.cookies`, `http.cookiejar`, `smtplib`, `imaplib`, `ftplib` |
| The running program | `sys`, `logging`, `logging.handlers`, `traceback`, `argparse`, `platform`, `getpass`, `locale` |

Nothing that runs code, loads code, starts a process, or reaches raw memory or the interpreter is on the list: `subprocess`, `ctypes`, `importlib.util` and `importlib.machinery`, `pkgutil`, `runpy`, `code`, `codeop`, `pdb`, `bdb`, `timeit`, `cProfile`, `profile`, `trace`, `site`, `posix`, `pty`, `mmap`, `gc`, `gettext`, `multiprocessing`, `signal`, `builtins`, `marshal`, `pickle`, `shelve`, `logging.config`, `asyncio.subprocess`, `concurrent.futures.process`, `sysconfig`, `ensurepip`, `venv`, `webbrowser`, `unittest.mock` and the rest of the standard library.

**Modules with a member list.** Some modules have safe and unsafe members. For these the scanner allows a written list of members and refuses the rest, because an allowlist stays safe when a later Python adds a member. The lists are `scanmods.MEMBERS`. `os` allows paths, the environment, files and info (no `system`, `popen`, `exec*`, `spawn*`, `fork*`, `kill`, `dup*`). `sys` allows `argv`, `version`, `version_info`, `platform`, `maxsize`, `byteorder`, `stdout`, `stderr`, `stdin`, `exit`, `flags`, `exc_info`, `getsizeof` and a few more, and never `modules`, `path`, `meta_path`, `path_hooks`, `_getframe`, `settrace`, `setprofile` or `excepthook`. `yaml` allows `safe_load`, `safe_load_all`, `safe_dump`, `dump` and the error classes, and not `load`, `unsafe_load`, `full_load` or the unsafe loaders. `asyncio` allows tasks, queues, locks, sleeping and streams, not subprocesses. `operator` allows pure functions, `attrgetter` and `methodcaller` (their names are read like `getattr`). `types` allows plain data types, not `FunctionType`, `CodeType` or `ModuleType`. `types.TracebackType` is allowed in a type annotation only, and a call of it is refused. `asyncio.TimerHandle` and `asyncio.Handle` are allowed as types, and their private names (`_run`) are refused, also on the result of `call_later`. `inspect` allows five checks, and not `signature`, `getmembers`, `currentframe` or `stack`. `shutil` allows file operations, not the modules it imports. `importlib.metadata` has no `entry_points`. `typing` is the one module with a deny list (`get_type_hints`, `ForwardRef`, `evaluate_forward_ref`, which evaluate strings). A module is never a value, so a member list cannot be walked around.

**How to ask for a new module.** Open a pull request to texzel-ext. Add the module to a group of `SUPPORTED_STDLIB` in `src/texzel_ext/scanmods.py` (and to `MEMBERS` if it has unsafe members), with the group's comment still true. Add tests in `tests/test_scan_hardening.py`: one test that the module is accepted, and tests that show its unsafe members are refused or that it has none. Show that the module cannot run code, load code, start a process, or reach raw memory or the interpreter, and say how you checked. Add a line to `CHANGELOG.md`. Add the extension that needs it, with its tests passing, as the reason.

**What the scanner cannot catch.** The scanner reads the syntax tree. It does not run the code, so it is not complete, and the sandbox is the real boundary. These are known and open:

* An attribute name that is built far from the call, for example `names[0]` out of a list that data fills, or a string from a file. `getattr(obj, name)` with a name that the scanner cannot fold is allowed on purpose (it is ordinary code). A name that is built from known pieces or that starts with `__` is refused, but a name that comes from data is not.
* A format template that comes from data (`template.format(obj)`). A format field can read attributes, but it cannot call anything, so it can only show a value.
* A file path that is built at run time can still name `/proc/self/mem`. Only a path that is written in the source, also in pieces, is refused.
* Writes to files that Python reads later: a package that finds the folder of an installed package (`importlib.resources.files("yaml")`, `__file__`) and writes a `.py` or `.pth` file there. The filesystem rules of the sandbox hold this, not the scanner.
* Dependency wheels. A wheel must be the published PyPI file, but nobody at Texzel reads what it does. An author can publish a bad library on PyPI too, so the list of libraries is part of what an owner approves.
* The environment (`PYTHONPATH`, `PYTHONSTARTUP`, `LD_PRELOAD`) that a later process reads. The sandbox holds the processes.
* Anything a supported module does by itself. `urllib.request` and `socket` reach the network (the scanner notes it, and the sandbox holds the hosts), and `zipfile`, `tarfile` and `shutil.unpack_archive` write files.

A pull request that closes one of these without a false positive on the example extensions is welcome. Do not read a passing scan as a promise that the code is safe.

Ordinary code is not refused: `getattr(obj, name)`, `json`, `base64.b64decode(data)`, `zlib.decompress(data)`, `re.compile`, `collections.namedtuple`, `os.environ.get` and `os.path.join`, a method named `exec`, `eval("1 + 2")` (the string is read like the rest of the file), `ast.literal_eval`, `yaml.safe_load`, an address in a docstring, a host such as `www.w3.org` that only names an XML namespace, `localhost`, a function parameter that has the name of a module, and `x.__class__.__name__`. Importing `socket`, `ssl`, `urllib.request` or `httpx` directly is a note (`scan_low_level_network`), not a refusal.

**A host or route built at run time.** `ctx.http.get(f"https://{region}.example.com")` or a path that the code joins at run time cannot be read. This is not refused. The scanner reports a note, "Texzel cannot tell which host ... connects to" (`scan_host_unknown`, or `scan_route_unknown` for a route), and the level does not change, because the sandbox holds the extension to the hosts and scopes in the manifest whatever its code says. The note is left out when the manifest has `network_any` or a `{settings.name}` host, since the manifest already says the host is chosen at run time.

`texzel ext scan` prints the result for a project, or for a package with `--package`. It exits 1 for undeclared access or code that cannot be read. `texzel ext validate` runs the same scan, prints the problems with the codes of the table below, and adds `derived_level` and `shown_level` to its `--json` report. `texzel ext index-check` runs it for every listed version and reports `scan_undeclared`, `scan_unreadable` and `scan_too_big`.
