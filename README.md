# Sesh

`seshReport` is a Python command-line tool for reporting on Nessus scan exports.
It helps administrators understand the impact and distribution of vulnerabilities
across Linux hosts and HPC clusters, connect findings to package requirements,
and document evidence-backed false-positive assessments.

## Quick start

Requires Python **3.10 or newer**. Text and HTML reporting have no third-party
runtime dependencies or network lookups. PDF export uses optional WeasyPrint
dependencies; see the setup below.

```sh
./seshReport scan.nessus
```

Or run `python3 seshReport scan.nessus`. Choose output with `-o text|html|pdf`
(also available as `--output`). Text is the default and is **always generated**:

| Selection | Files created |
| --- | --- |
| No option, or `-o text` | Vulnerability text and RPM text |
| `-o html` | Both text reports and HTML |
| `-o pdf` | Both text reports, HTML, and a PDF of that HTML |

The generated files are:

| File | Contents |
| --- | --- |
| `reports/scan.nessus.txt` | Findings by severity and plugin, affected hosts/groups, package requirements, CVEs, references, and assessments |
| `reports/scan.nessus.rpm.txt` | Installed RPMs mapped to reported replacement versions, plugins, severities, affected hosts, and assessment evidence |
| `reports/scan.nessus.html` | Self-contained HTML with a summary, optional findings index, visible host columns, package comparisons, and clickable advisory, CVE, and evidence links |
| `reports/scan.nessus.pdf` | PDF rendered from the saved HTML, with visible details and clickable links |

The HTML works offline; following external reference links requires network
access. It contains its own styling and requires no JavaScript or remote assets.

```sh
./seshReport scan.nessus --output-dir reports/run-01
./seshReport scan.nessus -o text
./seshReport scan.nessus -o html --include-plugin-output
./seshReport scan.nessus -o pdf
./seshReport scan.nessus -o pdf -I
./seshReport --help
```

The **Findings Index is omitted by default**. Add capital `-I` (or
`--include-index`) to include it in HTML and PDF. Detailed findings are always
included. The flag does not change either text report.

Repeated runs to the same directory replace reports with the same names. Use a
different output directory to retain earlier runs. Each report is replaced
atomically. Exit status is `0` on successful generation and `2` for an input,
configuration, rendering, or write error. Success does not mean the scan is free
of findings. A run creates only its selected outputs; previously generated files
of other formats are left in place. The former `--formats` option is replaced by
`-o` / `--output`.

## Optional PDF setup

Install the PDF extra in a project virtual environment:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[pdf]'
./seshReport scan.nessus -o pdf
```

WeasyPrint also needs native font/layout libraries, including Pango. If those
are missing, follow the platform-specific instructions in the
[WeasyPrint installation guide](https://doc.courtbouillon.org/weasyprint/stable/first_steps.html).
Only PDF runs import the renderer. If PDF export fails, the text and HTML reports
remain available, the command returns status `2`, and any previous PDF is retained.

PDF uses the exact HTML file generated during the run, with print-specific CSS.
It uses Letter pages, page numbers, and always-visible detail sections. The same data
and evidence links appear in HTML and PDF; no separate PDF report layout or data
processing path is maintained.

## Customer report header

If `customer.json` exists in the current working directory, `seshReport`
automatically uses its `customerName` for the report header. No extra flag is needed.
The local sample contains:

```json
{
  "customerName": "Customer Name, LLC"
}
```

```sh
./seshReport scan.nessus -o pdf -I
```

This produces **Customer Name, LLC — Nessus Report** in the HTML/PDF heading,
document title, and vulnerability text report. The RPM text report uses
**Customer Name, LLC — Nessus RPM Report**. If the file is absent, the heading
remains `Sesh`. The file is resolved from the directory where the command is run,
not the scan's directory. Names must be nonempty, single-line strings and are
escaped as text in HTML. Invalid configuration stops the run before reports are written.

The sample `customer.json` is included in the repository so it accompanies the
project on clones and pulls. Keep the committed value as `Customer Name, LLC`;
real customer names belong only in local edits and generated reports.

## Reading the reports

The summary shows **Scan Date** above **Scan Report Generated** in every output.
Scan Date comes from host `HOST_START` values, using the scanner's recorded
calendar date; scans with different host start dates show a date range. If only
`HOST_START_TIMESTAMP` is available, its date is shown in UTC and labeled as such.
Missing dates are reported explicitly; filenames and file modification dates
are not used to infer the scan date. Scan Report Generated is the date the report
is generated. `--as-of` controls false-positive rule evaluation independently;
when different, that evaluation date is shown separately.

HTML and PDF begin with three aligned severity bar charts: **Scan reported**,
**Remediated by RPM**, and **Awaiting RPM Fix**. Supplying
`--false-positives exceptions.local.json` adds **Documented false positives**
as the second panel, making four panels. `--exceptions` remains an alias.
The panel appears whenever a valid file is supplied, even if it contains no rules
or no rules match this scan.

All panels share a scale and count unique vulnerability plugin IDs at their
highest observed severity. **Remediated by RPM** counts plugins whose remaining
unresolved components all have RPM update targets in the scan. It describes
potential remediation, not confirmation that updates have been installed.
**Awaiting RPM Fix** counts plugins with any unresolved component lacking an RPM
update target, including missing or incomplete RPM evidence. A plugin with RPM
updates for only some hosts or packages belongs in **Awaiting RPM Fix**.

Fully covered false positives are excluded from both RPM panels. Partially
adjudicated plugins are classified using their remaining unresolved components.
The RPM panels plus fully covered false positives add up to **Scan reported**.
Informational-only plugins appear separately and empty panels show explicit zeros.
This uses scan evidence, without checking current OS vendor repositories or
inferring RPM availability from a generic software upgrade instruction. Both text
reports also include the awaiting count in their remediation summaries.

The bars are self-contained HTML/CSS and print into the PDF without JavaScript
or remote chart assets. The detailed severity table remains directly below them.

The optional findings index and detailed findings both run Critical, High, Medium, Low,
then Informational, with Plugin IDs ascending within each severity. Both have
explicit severity headings. In PDF, detailed findings start on a new page after
the summary, or after the index when `-I` is supplied. Ordering uses the highest numeric Nessus severity for each
plugin; the separately displayed scanner risk factor does not change that order.

Detail sections use an action-first layout: severity and counts, recommended action,
installed/required RPM comparison, and any documented false-positive evidence.
Affected hosts use columns selected by the longest hostname in each finding:
8 columns for 10 characters or fewer, 7 for 11, 6 for 12–16, 5 for 17–24,
4 for 25–34, 3 for 35–49, and 2 for 50 or more. Hosts are naturally sorted left
to right across each row (`node1`, `node2`, `node10`), with duplicates removed. Mixed assessments retain
each host's disposition beside its name. Scanner details, hosts, and advisory links
are always visible in both HTML and PDF. Long host tables can continue across PDF
pages with their heading repeated; narrow screens reflow host rows into two columns.

The reports distinguish **unique plugins**, **finding instances**, and **affected
hosts**. Multiple findings for a plugin on different ports, paths, or hosts remain
separate observations. Informational findings remain available but do not count
as requiring remediation. Scanner severity and risk factor are retained as
separate fields, even when they disagree. If a plugin has several severities,
its detail section uses the highest; the severity summary counts the original
instances and distinct plugins within each severity.

The RPM view preserves every extracted installed/required version relationship.
It does not choose a final upgrade version, compare RPM versions, or assert that
the scanner's suggested version is the only valid fix. Versions are displayed in
lexical order. Administrators can document a valid fix at the installed version
using the assessment mechanism below.

## Vulnerability rollups and RPM remediation potential

Every output labels the reporting unit explicitly. Vulnerability rollups exclude
severity-zero informational records:

| Unit | Deduplication |
| --- | --- |
| Unique vulnerability plugin IDs | A plugin counts once across all hosts and occurrences |
| Unique CVE IDs | A CVE counts once even when several plugins and hosts report it |
| Vulnerability finding instances | Each original severity 1-4 `ReportItem` counts once |
| Distinct host/CVE pairs | A CVE counts once per host, regardless of how many plugins report it |
| CVE appearances across findings | Each finding/CVE pair counts once; the same CVE can appear repeatedly across plugins and hosts |

For example, two plugins reporting the same CVE on two hosts represent **2 unique
plugins, 1 unique CVE, 2 host/CVE pairs, and 4 finding/CVE appearances**. These are
different units and must not be compared as if they were the same total. Findings
without CVE IDs remain in plugin and finding counts.

The **Update recommended** field marks RPM requirements with unresolved
vulnerability components and a scanner-required package string different from
the installed string. The summary counts **unique RPM package names**, stripping
the trailing version and release from RPM name-version-release strings. Installed
versions, required versions, hosts, and repeated findings do not multiply this
count. One package associated with ten plugins on one hundred hosts is one RPM
package to update, even though there may be one thousand finding instances.

Potential remediation is calculated after false-positive assessments, using the
union of relevant findings rather than summing per-package counts. A finding is
potentially fully remediable only when every unresolved component has an extracted
RPM requirement with a different target. Missing or incomplete package evidence
does not establish full coverage. Multiple packages may need updating together.

Separate rollups show unique plugin IDs and unique CVE IDs potentially resolved
across **all their remaining occurrences**, plus IDs with only partial RPM
coverage. A CVE present in two plugins is not counted as fully resolved if only
one of those plugins has an RPM-based fix. Percentages show numerator and denominator
for active plugin IDs, CVE IDs, finding instances, host/CVE pairs, and CVE
appearances. Active counts exclude informational and fully adjudicated components;
zero denominators display `N/A (0/0)`.

These are **scanner-based estimates**, not a claim that updates have been applied
or verified. Package version ordering and dependency resolution remain outside
this version's scope.

## Host groups

Grouping is optional and independent of hardware vendors and report formats.
Start from `examples/config.example.json` and save local configuration as
`config.local.json`:

```json
{
  "groups": {
    "compute": ["compute-*", "compute-*.example.invalid"],
    "login": ["login-*", "login-*.example.invalid"]
  }
}
```

Patterns use shell-style matching (`*`, `?`, character classes) against the
original host name and IP/FQDN/hostname aliases recorded in the scan. Matching is
case-insensitive. No DNS requests or automatic hostname shortening occur. Hosts
can belong to multiple groups; group counts can therefore overlap. CIDR selectors
are not implemented in this version.

```sh
./seshReport scan.nessus --config config.local.json
```

## Evidence-backed false positives

A scanner may require a newer RPM even though a fix has been backported into the
installed build. An assessment records the administrator's assertion, its scope,
and the evidence supporting it. It does **not** erase the original finding or
change the scanner's severity.

Copy `examples/exceptions.example.json` to `exceptions.local.json`, replace its
illustrative identifiers and evidence with your own, and run:

```sh
./seshReport scan.nessus \
  --config config.local.json \
  --false-positives exceptions.local.json
```

Each rule requires:

- A unique `id`, `reason`, `reviewed_by`, and ISO `reviewed_on` date.
- A finding selector: `plugin_ids`, `cves`, or both.
- A scope: `hosts`, `groups`, or both.
- At least one `evidence` object containing a `title` and an HTTP(S) `url`.
- Explicit CVE coverage, or `covers_entire_finding: true` for an intentional
  exception covering the complete finding.

Rules may also specify:

- `installed_rpms`: exact installed RPM strings, including version and release.
  A different installed build will not match. This is recommended for backport
  assertions; no version-range inference is performed.
- `operating_system`: a case-sensitive shell-style pattern against the complete
  OS description recorded in the scan.
- `review_after`: an ISO date after which the rule stops applying pending review.

All supplied selector fields must match. Within a list, any entry may match.
For example, supplying both `hosts` and `groups` restricts the rule to hosts that
also belong to a listed group. Missing required scan data does not match a
selector. Undefined groups, duplicate rule IDs, unknown configuration fields,
and malformed rules are errors.

Assessments are applied **before aggregation**, to each host's finding and its
package/CVE combinations. A rule for one host cannot clear another host's finding.
For a multi-package or multi-CVE finding, all combinations must be covered to
classify the whole finding as false positive. Nessus does not always provide a
precise package-to-CVE mapping, so this version conservatively considers every
listed CVE against every extracted package requirement. A rule without an RPM
selector covers its selected CVEs across all packages within the matched finding.
Whole-finding rules cannot also specify CVE or RPM restrictions.

Reports show four dispositions:

| Disposition | Meaning |
| --- | --- |
| Requires review/remediation | No applicable false-positive coverage |
| Partially adjudicated | Some package/CVE components are covered; others remain open |
| False positive (documented) | All components are covered by matching assessments |
| Informational | Scanner severity zero; excluded from remediation counts |

Evidence links, reasons, reviewers, dates, and matched coverage are retained in
the reports. They document a human assessment; Sesh does not retrieve a URL or
automatically verify its claim. Rules are reevaluated on every run. Future-dated,
overdue, and unmatched rules produce explicit warnings. To reproduce an assessment
at a fixed date, pass `--as-of YYYY-MM-DD`.

## Current scope

This initial version supports Nessus v2 exports, including single-host scans,
missing optional fields, host grouping, and the `Remote package installed` /
`Should be` package-output format used by Red Hat local security checks. Other
findings remain visible even when no RPM pair can be extracted. Original plugin
output is retained during processing and can be included in the vulnerability
and HTML views with `--include-plugin-output`.

XML is processed one host at a time, and repeated text is shared in memory.
Normalized findings and output strings are held in memory, so memory usage still
grows with scan size. Files containing DTD/entity declarations are rejected.
Some Nessus exports split one host's findings across several `ReportHost` entries.
Entries with the same name are merged, with a warning, only when they are in the
same `Report`, have identical host properties, and share no finding (plugin ID,
port, and protocol). Any other repeated `ReportHost` name is rejected rather than
silently merging separate scans or assessments.

Planned follow-on work includes broader package-output support, richer HTML
filtering and distribution summaries, and CSV export. Slack message formatting
and delivery are lower-priority integrations and are not implemented yet.

## Development

See [AGENTS.md](AGENTS.md) for project conventions, reporting invariants, validation,
and guidance for keeping private scan data out of the codebase.

```sh
python3 -m unittest discover -s tests -v
```

The executable calls the `sesh_report` package:

| Module | Responsibility |
| --- | --- |
| `parser.py`, `models.py` | Scan observations, host identity, package extraction |
| `config.py`, `adjudication.py` | Validated configuration and evidence-backed decisions |
| `reports.py` | Shared aggregation and text/HTML presentation |
| `charts.py` | Unique-plugin severity rollups and aligned HTML/PDF bars |
| `rollups.py` | Explicit plugin/CVE counting units and potential RPM remediation coverage |
| `pdf.py` | Optional conversion of the saved HTML report to PDF |
| `cli.py` | Command-line options and report writes |

Tests use synthetic scan data and fictional site details. Keep customer-specific
names, network addresses, paths, branding, scans, and assessments out of source
and examples. `.gitignore` excludes all `.nessus`, `.txt`, `.html`, and `.pdf` files,
scan-derived files, the report directory, and the default local configuration
and exception files. Store other private inputs outside the repository or add
explicit ignore rules before using them here.



