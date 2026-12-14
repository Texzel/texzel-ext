# Commands

The command is `texzel ext <command>`. Every command takes `--json` (print one JSON object) and `--path` (the project folder, the current one by default).

| Command | What it does |
|---|---|
| `new NAME` | Make a project. Options: `--kind`, `--connector`, `--id`, `--events`, `--dir`. |
| `validate` | Check the manifest, then the code. Exit 0 when clean, 1 when there are errors, 3 when there is no manifest. |
| `test` | Validate, run `pytest` on `tests/`, check that the `sample` of every action fits its `output` schema and every declared event has a sample event, and run the extension once per declared event with the network closed. An action is a named operation that the manifest declares under `actions`, with an `inputs` schema, an `output` schema and a `sample` (an example answer). |
| `dev` | Run your extension on your computer against a fake Texzel server on 127.0.0.1. Options: `--setting K=V`, `--secret K=V`, `--route HOST=URL`, `--port`. See [Trying an extension with dev](first-extension.md#trying-an-extension-with-dev). |
| `fire TYPE`, `call WHAT`, `logs` | With `dev` running: send it a sample event, call one handler (`test`, `list_items`, `options NAME` or `action NAME`), and print the lines your code logged. |
| `events [TYPE]` | List the 243 event types and their samples. With a type: print a sample, or the schema (`--schema`), or the sample names (`--fixtures`). |
| `schema NAME` | Print `manifest`, `events` or `index`, the JSON Schemas that ship in the package. |
| `package` | Build `dist/<id>-<version>.tzx`. Options: `--out`, `--skip-tests`, `--wheels LIB ...`. With `--wheels`, the libraries and their dependencies are downloaded for Python 3.12 and 3.13 on both machine types. The command prints the full list, leaves out what the SDK supplies, and stops for a library with compiled code. |
| `keygen`, `sign FILE`, `verify FILE` | Make a key pair, write `FILE.minisig`, check a signature and the `SHA256SUMS` file. |
| `publish --artifact-url URL` | Build your file for the public extension index. `--dry-run` prints it. With `--index GIT_ADDRESS` it clones the index, adds the file on a new branch and pushes the branch. See [The extension index](repos.md#the-extension-index). |
| `index-check` | Run the checks of the index CI on a checkout of the index. |
| `install SOURCE` | Send a package (a file or an https address) to a server with `--server` (the server's https address, such as `https://texzel.example.net`) and `--token`. The token must be a full access API token of that server. The server's quickstart says to make it under Settings > Security. The owner then confirms the install in the server's settings. |
| `scan` | Read the code and say what it uses, without running it. `--package FILE.tzx` scans a package. See [What the scanner reads](scanner.md#what-the-scanner-reads). |
| `push FILE` | Send a built package to the incoming slot of its extension on a server (`--server`, `--token`, `--signature`). The owner presses Update there. See [Repos, format 1](repos.md#repos-format-1). |
| `egress` | Show what each installed extension may reach now. Needs `--server`, and an API token with the `boundary:read` scope (a scope of the server's API token, not one for `permissions.data`). This SDK does not make tokens. |
| `mcp` | Start a development MCP server (the protocol coding assistants use for tools) on standard input and output. See [Using mcp with a coding assistant](#using-mcp-with-a-coding-assistant). |

The schemas are also available in code as `texzel_ext.schemas_dir()`, which holds `manifest.schema.json`, `events.schema.json` and `index.schema.json`.

## Configuration

The SDK has no configuration file. These environment variables change its behaviour:

| Variable | Default | Meaning |
|---|---|---|
| `TEXZEL_EXT_KEYS` | `~/.config/texzel-ext` | The folder where `keygen`, `sign` and `verify` keep `minisign.key` and `minisign.pub`. |
| `TEXZEL_EXT_KEY_PASSWORD` | ask on the terminal | The password of your secret key. Set it (an empty string is allowed) to sign without a prompt, for example in CI. |
| `TEXZEL_TOKEN` | none | The API token for `install` and `egress`. The `--token` argument wins. |

Everything else is an argument of a command. The settings of an extension are in its manifest.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | It worked. |
| 1 | A check failed (validation, tests, a bad signature, an install the server rejected). |
| 2 | The command or an option is wrong. |
| 3 | A file or a server could not be reached, for example no manifest in the folder. |
| 4 | The server refused the token. |

## Using mcp with a coding assistant

`texzel ext mcp` starts an MCP server that speaks on standard input and output. Its tools are `list_events`, `get_event_schema`, `get_fixture`, `fire_event`, `read_logs`, `check_permissions`, `validate`, `run_tests` and `get_api_operation`. `fire_event` and `read_logs` need `texzel ext dev` running.

Add it to your assistant as a local MCP server. Most assistants take a block like this, though the key names differ between assistants. `texzel` must be on the assistant's `PATH`.

```json
{
  "mcpServers": {
    "texzel-ext": {
      "command": "texzel",
      "args": ["ext", "mcp", "--path", "/path/to/your/extension"]
    }
  }
}
```
