"""What own extension code may import, and which members of a module it may reach. `texzel_ext.scan` reads these tables.

The scanner is an allowlist for imports. Code that imports a module that is not here is refused with the rule `module_unsupported`. To ask for a module,
open a pull request that adds it to a group below, with a test in tests/test_scan_hardening.py that shows the module cannot run code, load code, start a
process, or reach raw memory or the interpreter. The sandbox stays the real boundary. This list only keeps the scanner able to read what the code does.
"""

from __future__ import annotations

import sys

# Supported standard library modules, by group. Each name is exact: `os.path` is listed, `os.fork` is not a module, and `logging.config` is not listed.
SUPPORTED_STDLIB: dict[str, tuple[str, ...]] = {
    # Text and parsing. No module here runs code from the text it reads.
    "text": ("string", "re", "textwrap", "unicodedata", "difflib", "fnmatch", "shlex", "html", "html.parser", "html.entities"),
    # Data formats. Only readers and writers for data. Code is never loaded from them (no pickle, marshal or shelve).
    "formats": ("json", "json.decoder", "json.encoder", "csv", "configparser", "tomllib", "plistlib", "xml", "xml.etree", "xml.etree.ElementTree", "xml.dom",
                "xml.dom.minidom", "xml.sax", "xml.sax.saxutils", "email", "email.message", "email.utils", "email.parser", "email.policy", "email.header",
                "email.mime", "email.mime.text", "email.mime.multipart", "email.mime.base", "email.mime.application", "email.mime.image", "email.mime.audio",
                "email.mime.nonmultipart", "email.encoders", "email.errors", "email.generator", "email.headerregistry", "email.charset", "quopri",
                "mimetypes", "wave", "xml.parsers", "xml.parsers.expat"),
    # Hashes, codecs, compression and ids. A decoded payload that is run is still refused by `encoded_exec`.
    "encoding": ("base64", "binascii", "hashlib", "hmac", "secrets", "uuid", "zlib", "gzip", "bz2", "lzma", "zipfile", "tarfile", "codecs", "struct"),
    # Numbers and data structures.
    "numbers": ("math", "cmath", "decimal", "fractions", "statistics", "random", "numbers", "array", "bisect", "heapq", "graphlib", "colorsys"),
    # Language helpers that do not reach the interpreter. `types`, `typing` and `ast` are listed with a short member list or a deny list (see MEMBERS, DENY).
    "language": ("__future__", "abc", "enum", "dataclasses", "typing", "types", "collections", "collections.abc", "itertools", "functools", "operator", "copy",
                 "pprint", "reprlib", "weakref", "contextlib", "contextvars", "warnings", "ast", "atexit", "errno", "inspect"),
    # Time.
    "time": ("datetime", "time", "calendar", "zoneinfo", "sched"),
    # Files and paths. `os`, `os.path` and `shutil` have a member list, so `os.system` and `shutil.os` are not reachable.
    "files": ("os", "os.path", "pathlib", "shutil", "tempfile", "glob", "io", "stat", "filecmp", "sqlite3"),
    # Package data and metadata. `importlib` itself has a member list that only allows `resources` and `metadata`.
    "package data": ("importlib", "importlib.resources", "importlib.metadata"),
    # Threads and asyncio. `concurrent.futures` has a member list without process pools, and `asyncio.subprocess` is not listed.
    "concurrency": ("threading", "queue", "asyncio", "concurrent", "concurrent.futures"),
    # Network clients. A direct use is a note (`scan_low_level_network`). The sandbox holds the extension to the manifest hosts.
    "network": ("socket", "ssl", "ipaddress", "urllib", "urllib.parse", "urllib.error", "urllib.request", "urllib.robotparser", "http", "http.client",
                "http.cookies", "http.cookiejar", "smtplib", "imaplib", "ftplib"),
    # The running program, with a member list for `sys`, `logging` and `traceback`.
    "program": ("sys", "logging", "logging.handlers", "traceback", "argparse", "platform", "getpass", "locale"),
}
SUPPORTED = frozenset(m for group in SUPPORTED_STDLIB.values() for m in group)
SUPPORTED_ROOTS = frozenset(m.split(".")[0] for m in SUPPORTED)

# Third party packages that the SDK makes available (its own dependencies). A wheel under `wheels/` adds its top level names for that package only.
SDK_PACKAGES = frozenset({"httpx", "yaml", "packaging", "jsonschema", "cryptography", "dateutil", "icalendar", "markdown_it", "bs4"})
# Packages of that list that own code may use in part only: the modules it may import (`None` is any module of the package). The rest of the package, and the
# modules of its own dependencies, are refused. `dateutil.tz.win` imports `ctypes`, and `typing_extensions` (a dependency of `icalendar`) calls `eval` on type hints.
PACKAGE_MODULES: dict[str, frozenset[str] | None] = {
    "dateutil": frozenset({"dateutil", "dateutil.parser", "dateutil.relativedelta", "dateutil.rrule", "dateutil.tz", "dateutil.utils"}),
    "icalendar": None,
    "markdown_it": frozenset({"markdown_it", "markdown_it.token"}),
    "bs4": frozenset({"bs4", "bs4.element"}),
}
# Modules of a supplied package that are modules and not classes (a name bound to one may be the base of an attribute, and no more).
PACKAGE_MODULE_NAMES = frozenset(m for ms in PACKAGE_MODULES.values() if ms for m in ms)
# Dependencies of the supplied packages. Own code may not import them. They are refused as `module_unsupported`, and not reached through a package.
DEPENDENCY_ONLY = frozenset({"typing_extensions", "mdurl", "soupsieve", "tzdata"})
# Every top level name that the SDK or its dependencies supply. The runtime puts the wheels of a package first on `sys.path`, so a wheel that ships one of these
# names would replace the supplied one. A wheel may not ship any of them. `tests/test_scan_wheels.py` checks that the list holds every name of the installed
# dependencies of texzel-ext.
SDK_SUPPLIED = frozenset("""_cffi_backend _pytest _yaml annotated_types anyio attr attrs bs4 certifi cffi cryptography dateutil h11 httpcore httpx icalendar idna iniconfig jsonschema
    jsonschema_specifications markdown_it mdurl packaging pluggy py pycparser pydantic pydantic_core pygments pytest referencing rpds securesystemslib soupsieve
    tuf typing_extensions typing_inspection tzdata urllib3 yaml sniffio charset_normalizer requests exceptiongroup tomli colorama texzel_proto texzel_ext""".split())
# Public modules of texzel_ext. The others start processes (`cli`, `package`, `devserver`, `runner`) or are for tools that build and sign a repo.
TEXZEL_EXT_MODULES = frozenset({"errors", "ext", "fakedevice", "fakeoauth", "fixtures", "models", "oauthbrowser", "oauthdevice", "protocol", "testing", "web", "text", "dates", "ical", "vcard", "recordings"})
# A third party module path that reaches compiled code or raw memory.
DENIED_PATH_PARTS = frozenset({"bindings", "ffi", "_cffi_backend"})

# Members that a module allows, when it has both safe and unsafe members. Anything else on that module is refused (`module_member`).
# An allowlist is used (not a refuse list) wherever the module reaches processes, the interpreter or the import system, because a new member of a later Python
# version is then refused until someone reads it.
MEMBERS: dict[str, frozenset[str]] = {
    # `os`: paths, the environment, files and info. Not system, popen, exec*, spawn*, fork*, kill, dup*, chroot or setuid.
    "os": frozenset("""path environ getenv name sep altsep linesep pathsep curdir pardir extsep devnull getcwd listdir scandir walk makedirs mkdir remove unlink rename
        replace rmdir removedirs stat lstat chmod utime urandom cpu_count fspath fsencode fsdecode PathLike DirEntry getpid getlogin uname isatty get_terminal_size
        terminal_size access R_OK W_OK X_OK F_OK readlink symlink link truncate strerror error stat_result SEEK_SET SEEK_CUR SEEK_END getuid getgid fsync fstat""".split()),
    # `sys`: harmless values. Never modules, path, meta_path, path_hooks, path_importer_cache, _getframe, settrace, setprofile, excepthook or addaudithook.
    "sys": frozenset("""argv byteorder exit flags float_info getdefaultencoding getfilesystemencoding getrecursionlimit getsizeof hexversion implementation maxsize
        maxunicode platform stderr stdin stdout version version_info exc_info intern exception orig_argv executable""".split()),
    "shutil": frozenset("""copy copy2 copyfile copyfileobj copymode copystat copytree disk_usage get_terminal_size make_archive move rmtree unpack_archive which chown
        ignore_patterns Error SameFileError get_archive_formats get_unpack_formats""".split()),
    # `asyncio`: tasks, queues, locks, sleeping and streams. Not subprocesses, the policy, or signal handlers.
    "asyncio": frozenset("""run sleep gather wait wait_for create_task ensure_future Queue PriorityQueue LifoQueue Lock Event Semaphore BoundedSemaphore Condition Task Future
        TimeoutError CancelledError InvalidStateError QueueEmpty QueueFull get_running_loop get_event_loop new_event_loop iscoroutinefunction iscoroutine shield as_completed
        timeout TaskGroup to_thread run_coroutine_threadsafe current_task all_tasks Runner open_connection StreamReader StreamWriter wrap_future isfuture
        AbstractEventLoop Barrier FIRST_COMPLETED FIRST_EXCEPTION ALL_COMPLETED TimerHandle Handle""".split()),
    "concurrent.futures": frozenset("""ThreadPoolExecutor Future Executor as_completed wait FIRST_COMPLETED FIRST_EXCEPTION ALL_COMPLETED TimeoutError CancelledError
        BrokenExecutor InvalidStateError""".split()),
    # `operator`: pure functions. attrgetter and methodcaller are allowed, and their names are read like getattr.
    "operator": frozenset("""add sub mul truediv floordiv mod neg pos abs eq ne lt le gt ge not_ truth and_ or_ xor invert lshift rshift contains countOf indexOf getitem
        setitem delitem concat iadd index is_ is_not length_hint pow matmul itemgetter attrgetter methodcaller""".split()),
    # `types`: plain data types. Not FunctionType, CodeType, LambdaType, MethodType, FrameType or ModuleType (they build or reach code).
    # `TracebackType` is for annotations only: the scanner refuses a call of it and any other use outside an annotation.
    "types": frozenset("SimpleNamespace MappingProxyType GenericAlias NoneType EllipsisType NotImplementedType coroutine DynamicClassAttribute TracebackType".split()),
    # `inspect`: only the checks for coroutines. `signature` can run `eval` on a text signature, and `stack`, `currentframe` and `getmembers` reach frames and code.
    "inspect": frozenset("iscoroutinefunction iscoroutine isawaitable isasyncgen cleandoc".split()),
    # `wave` imports `builtins` and `sys`, which stay out of reach (`UNSAFE_REACH`).
    "wave": frozenset("open Wave_read Wave_write Error".split()),
    # `xml.parsers.expat`: to catch the error of `xml.dom.minidom`. Not the parser, which is C code.
    "xml.parsers.expat": frozenset("ExpatError errors".split()),
    "string": frozenset("ascii_letters ascii_lowercase ascii_uppercase digits hexdigits octdigits punctuation printable whitespace capwords Template".split()),
    "importlib": frozenset({"resources", "metadata"}),
    # `importlib.metadata`: no entry_points, which load code from another package.
    "importlib.metadata": frozenset("version metadata requires files distribution packages_distributions PackageNotFoundError Distribution PackagePath".split()),
    "logging": frozenset("""getLogger Logger basicConfig DEBUG INFO WARNING WARN ERROR CRITICAL FATAL NOTSET Handler StreamHandler FileHandler NullHandler Formatter Filter
        LogRecord LoggerAdapter captureWarnings getLevelName disable exception info warning error critical debug log addLevelName shutdown root handlers
        getLevelNamesMapping""".split()),
    "traceback": frozenset("""format_exc format_exception format_exception_only print_exc print_exception format_tb format_stack extract_tb extract_stack print_tb
        print_stack TracebackException StackSummary FrameSummary""".split()),
    "threading": frozenset("""Thread Lock RLock Event Condition Semaphore BoundedSemaphore Timer Barrier local current_thread main_thread active_count enumerate get_ident
        get_native_id ThreadError TIMEOUT_MAX BrokenBarrierError""".split()),
    "ast": frozenset("literal_eval parse unparse dump".split()),
    # `yaml`: safe loading and dumping, and error classes. Not load, unsafe_load, full_load, UnsafeLoader or Loader, which can build any object.
    "yaml": frozenset("""safe_load safe_load_all safe_dump safe_dump_all dump dump_all SafeLoader SafeDumper CSafeLoader CSafeDumper YAMLError MarkedYAMLError error""".split()),
    # `dateutil`: five modules. Not `tz.win` and `tzwin` (they import `ctypes`), and not `zoneinfo` or `easter`.
    "dateutil": frozenset("parser relativedelta rrule tz utils".split()),
    "dateutil.tz": frozenset("""tzutc tzoffset tzlocal tzfile tzrange tzstr tzical gettz enfold datetime_ambiguous datetime_exists resolve_imaginary available_iana_timezones UTC
        TZPATH reset_tzpath DeprecatedTzFormatWarning DeprecatedTzKeyWarning""".split()),
    # `markdown_it`: the parser and its tokens. The SDK helper `texzel_ext.text` uses the `js-default` preset, which escapes raw HTML.
    "markdown_it": frozenset("MarkdownIt token".split()),
    # `bs4`: parse and walk a document. Name the parser: `BeautifulSoup(text, "html.parser")`.
    "bs4": frozenset("BeautifulSoup Tag NavigableString Comment element".split()),
    "bs4.element": frozenset("Tag NavigableString Comment".split()),
    # The helper modules of the SDK. Only their public names (`__all__`) are reachable, so `texzel_ext.web.httpx` or `texzel_ext.text.BeautifulSoup` is refused. A test
    # keeps each list equal to the `__all__` of the module.
    "texzel_ext.web": frozenset("call pages retry_after sigv4 verify_hmac".split()),
    "texzel_ext.text": frozenset("Block to_blocks to_html to_markdown to_plain".split()),
    "texzel_ext.dates": frozenset("MAX_OCCURRENCES MAX_RANGE_DAYS parse parse_date repeat to_zone zone".split()),
    "texzel_ext.ical": frozenset("CalendarTooBig Event MAX_BYTES MAX_EVENTS read write_event write_task".split()),
    "texzel_ext.vcard": frozenset("Contact Labeled VCardTooBig parse write".split()),
    "texzel_ext.recordings": frozenset("Recording RecordingLine RecordingTask Recordings".split()),
}
# Modules that are mostly safe, with a few members that evaluate strings or load code. These are refused, and the rest is allowed.
DENY: dict[str, frozenset[str]] = {
    "typing": frozenset({"get_type_hints", "ForwardRef", "evaluate_forward_ref"}),
}
# Reaching a module through another module (`shutil.os`, `h.sys`) is refused when the attribute is one of these names. It is every standard library module
# that is not supported, and the supported ones that have a member list, because the member list does not follow the module to a second name.
UNSAFE_REACH = frozenset((set(sys.stdlib_module_names) - SUPPORTED_ROOTS) | set(MEMBERS) | set(DENY) | {"posix", "nt", "builtins"} | DEPENDENCY_ONLY) - {"string", "error", "parser"}

# Attribute names that reach the interpreter, other than dunder names, and so are refused on any object.
INTERNAL_ATTRS = frozenset("""f_globals f_locals f_builtins f_back f_code f_trace tb_frame gi_frame gi_code cr_frame cr_code ag_frame ag_code func_globals func_code
    subprocess_exec subprocess_shell create_subprocess_exec create_subprocess_shell load_extension enable_load_extension entry_points""".split())
# Dunder names that ordinary code needs. `__class__` is allowed only as `x.__class__.__name__`.
DUNDER_ATTRS = frozenset("""__cause__ __context__ __suppress_context__ __members__ __name__ __qualname__ __doc__ __init__ __new__ __file__ __module__ __version__ __all__ __slots__ __annotations__ __eq__ __ne__ __lt__ __le__ __gt__
    __ge__ __hash__ __repr__ __str__ __len__ __iter__ __next__ __enter__ __exit__ __aenter__ __aexit__ __call__ __contains__ __getitem__ __setitem__ __delitem__
    __bool__ __post_init__ __set_name__ __setattr__ __delattr__ __add__ __radd__ __sub__ __mul__ __format__ __bytes__ __fspath__ __await__ __aiter__ __anext__""".split())
DUNDER_NAMES = frozenset("__name__ __file__ __doc__ __all__ __version__ __package__ __debug__ __class__ __qualname__ __module__ __slots__ __annotations__ __future__".split())
# Builtins that may be called but never taken as a value, and never rebound.
GUARDED_BUILTINS = frozenset("exec eval compile __import__ getattr setattr delattr globals vars locals breakpoint".split())
# Private names that are refused on these types, because a handle or a traceback is a way to the machinery that runs a call (`asyncio.TimerHandle._run`).
GUARDED_TYPES = frozenset({"asyncio.Handle", "asyncio.TimerHandle", "types.TracebackType"})
# Calls that give a handle. A name that is set from one is a handle, and its private names are refused too.
HANDLE_MAKERS = frozenset({"call_later", "call_at", "call_soon", "call_soon_threadsafe"})
# A short way forward for refusals that many extensions meet. It is added to the message.
HINTS: dict[str, str] = {
    "asyncio.exceptions": "Use asyncio.TimeoutError, asyncio.CancelledError or asyncio.InvalidStateError instead.",
    "importlib.import_module": "Use an import statement instead. The module name is fixed, so nothing needs to be loaded at run time.",
}
