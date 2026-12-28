# JSON report, schema version 1

Use `depguard inventory --format json <directory>` for local inventory or
`depguard scan --format json <directory>` to also look up advisories. Put
the flags before the directory. Read the report from stdout and keep the
exit code: a nonzero exit can still come with a useful report. If the
command fails before it can produce a report, check stderr.

## Interpreting a result

Check `schema_version` first. Then check **both** status fields before
interpreting the findings.

| Field | Values |
| --- | --- |
| `inventory_status` | `complete`: inventory completed for supported inputs. `partial`: coverage is incomplete, for example when no supported lockfiles were found. |
| `advisory_status` | `not_requested`: inventory only. `complete`: lookup completed for the collected dependencies. `partial`: lookup did not finish; earlier matches may still be present. |

Incomplete coverage takes precedence over findings. In particular, a
complete advisory lookup does not repair a partial inventory.

| Exit | Meaning | Example |
| --- | --- | --- |
| 0 | Complete inventory with no findings. An inventory-only run has **not** checked advisories. | [Inventory only](../examples/reports/inventory.json) |
| 1 | Complete coverage with at least one match. | [Scan with a match](../examples/reports/findings.json) |
| 2 | Partial inventory, partial advisory lookup, or a command error. | [A match followed by a failed lookup page](../examples/reports/incomplete.json) |

The examples use a synthetic package and advisory, a placeholder root and
a fixed timestamp. The advisory URL illustrates the format, not a real report.

## Fields

| Field | Type | Meaning |
| --- | --- | --- |
| `schema_version` | integer | Report format version, currently `1`. |
| `root` | string | Absolute target directory. Redact local paths before sharing reports. |
| `generated_at` | string | UTC report generation time in RFC 3339 format, not the age of advisory data. |
| `inventory_status`, `advisory_status` | strings | Independent coverage indicators described above. |
| `dependencies` | array | Locked packages, including development dependencies. |
| `runtimes` | array | Declared runtime versions or constraints. These are **unverified**: neither deployed versions nor runtime advisories are checked. |
| `findings` | array | Known advisory matches for dependency occurrences. |
| `issues` | array | Problems that prevented complete coverage. |
| `limitations` | array of strings | Scope caveats, including what was not verified. |

### Array entries

- **Dependency:** `ecosystem` (`npm` or `Packagist`), `name`, `version`,
  `lockfile` (path relative to the root), and `location` (npm package path
  within the lockfile or Composer package name) are strings. `dev` is a
  boolean indicating a development dependency.
- **Runtime:** `name` (`node` or `php`), `declared` (the declaration),
  and `source` (the file containing it) are strings.
- **Finding:** `dependency` is a full dependency object, not an array index.
  `id` and `url` are the advisory identifier and link, both strings.
- **Issue:** `path` identifies the affected input or service (for example
  `OSV`), and `message` describes the problem. Both are strings. Use the
  status fields for decisions rather than matching message text.

See the [report types](../internal/model/model.go) and
[CLI exit logic](../cmd/depguard/main.go).
