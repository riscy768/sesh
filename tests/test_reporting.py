"""Synthetic cases covering host scope, partial fixes, and output consistency."""

import contextlib
from datetime import date
import io
from html.parser import HTMLParser
import json
import re
from pathlib import Path
import tempfile
import unittest
from xml.sax.saxutils import escape

from sesh_report.adjudication import assess
from sesh_report.cli import main
from sesh_report.config import load_groups, load_rules
from sesh_report.parser import parse_scan
from sesh_report.reports import ReportData, host_column_count, render_host_table, render_html, render_rpms, render_vulnerabilities

TODAY = date(2026, 6, 1)
INSTALLED = "example-agent-1.0-4.el10"
REQUIRED = "example-agent-1.1-1.el10"


def item(plugin=900001, severity=3, installed=INSTALLED, cves=("CVE-2020-0001", "CVE-2020-0002"), output=None):
    if output is None:
        output = f"Remote package installed : {installed}\nShould be : {REQUIRED}\n"
    return f'''<ReportItem pluginID="{plugin}" pluginName="Example finding" severity="{severity}" port="0" protocol="tcp">
    <risk_factor>Medium</risk_factor><synopsis>Example synopsis</synopsis><solution>Review package fixes.</solution>
    {''.join(f'<cve>{cve}</cve>' for cve in cves)}
    <see_also>https://example.invalid/advisory</see_also>
    <plugin_output>{escape(output)}</plugin_output></ReportItem>'''


def host(name="compute-01", items=None):
    return f'''<ReportHost name="{name}"><HostProperties>
      <tag name="host-fqdn">{name}.example.invalid</tag>
      <tag name="operating-system">Example Linux 10</tag>
      </HostProperties>{item() if items is None else items}</ReportHost>'''


def document(hosts):
    return f'<NessusClientData_v2><Report name="Synthetic scan">{hosts}</Report></NessusClientData_v2>'


def rule(**overrides):
    result = {"id": "backport", "plugin_ids": [900001], "cves": ["CVE-2020-0001", "CVE-2020-0002"],
              "hosts": ["compute-01"], "installed_rpms": [INSTALLED], "reason": "Installed build contains the fixes.",
              "evidence": [{"title": "Vendor assertion", "url": "https://example.invalid/advisory"}],
              "reviewed_by": "Example administrator", "reviewed_on": "2026-01-01"}
    result.update(overrides)
    return result


class ReportingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / "scan.xml"

    def scan(self, hosts, groups=None):
        self.path.write_text(document(hosts), encoding="utf-8")
        return parse_scan(self.path, groups or {})

    def rules(self, rules, groups=None):
        path = self.root / "exceptions.json"
        path.write_text(json.dumps({"rules": rules}), encoding="utf-8")
        return load_rules(path, groups or {}, TODAY)

    def test_single_and_multi_host_with_repeated_plugin_occurrences(self):
        scan = self.scan(host(items=item() + item(output="Different path")) + host("compute-02"))
        self.assertEqual(len(scan.hosts), 2)
        self.assertEqual(len(scan.findings), 3)
        self.assertEqual(scan.findings[0].packages[0].installed, INSTALLED)
        self.assertEqual(scan.findings[0].severity, 3)
        self.assertEqual(scan.findings[0].risk_factor, "Medium")
        self.assertEqual(len(self.scan(host()).findings), 1)

    def test_missing_optional_fields_and_information(self):
        xml = '<ReportItem pluginID="900002" pluginName="Inventory" severity="0"/>'
        scan = self.scan(host(items=xml))
        assessments, _ = assess(scan, [])
        self.assertEqual(assessments[0].status(), "informational")
        self.assertEqual(scan.findings[0].packages, ())
        self.assertEqual(scan.findings[0].output, "")

    def test_host_scoped_fix_does_not_clear_other_host_or_changed_build(self):
        scan = self.scan(host() + host("compute-02") + host("compute-03", item(installed="example-agent-1.0-3.el10")))
        rules, _ = self.rules([rule(hosts=["compute-01", "compute-03"])])
        assessments, matched = assess(scan, rules)
        self.assertEqual([a.status() for a in assessments], ["false_positive", "open", "open"])
        self.assertEqual(matched, {"backport"})

    def test_partial_cve_coverage_requires_remaining_fix(self):
        scan = self.scan(host())
        rules, _ = self.rules([rule(cves=["CVE-2020-0001"])])
        assessments, _ = assess(scan, rules)
        self.assertEqual(assessments[0].status(), "partial")
        self.assertEqual(assessments[0].status(scan.findings[0].packages[0]), "partial")
        rules, _ = self.rules([rule(cves=["CVE-2020-0001"]), rule(id="second-fix", cves=["CVE-2020-0002"])])
        assessments, _ = assess(scan, rules)
        self.assertEqual(assessments[0].status(), "false_positive")

    def test_partial_package_coverage_is_visible_in_rpm_view(self):
        output = f'Remote package installed : {INSTALLED}\nShould be : {REQUIRED}\n\nRemote package installed : example-library-1-1\nShould be : example-library-2-1'
        scan = self.scan(host(items=item(output=output)))
        rules, _ = self.rules([rule()])
        assessments, _ = assess(scan, rules)
        self.assertEqual(assessments[0].status(), "partial")
        packages = scan.findings[0].packages
        self.assertEqual([assessments[0].status(p) for p in packages], ["false_positive", "open"])

    def test_incomplete_package_output_cannot_clear_the_entire_finding(self):
        output = f'Remote package installed : {INSTALLED}\nShould be : {REQUIRED}\nRemote package installed : another-package-1-1\nUnknown requirement format'
        scan = self.scan(host(items=item(output=output)))
        self.assertFalse(scan.findings[0].packages_complete)
        self.assertTrue(scan.warnings)
        rules, _ = self.rules([rule()])
        assessments, _ = assess(scan, rules)
        self.assertEqual(assessments[0].status(), "partial")

    def test_group_and_host_selectors_intersect_using_scan_aliases(self):
        groups = {"compute": ("*.example.invalid",)}
        scan = self.scan(host() + host("compute-02"), groups)
        rules, _ = self.rules([rule(hosts=["compute-01.example.invalid"], groups=["compute"])], groups)
        assessments, _ = assess(scan, rules)
        self.assertEqual([a.status() for a in assessments], ["false_positive", "open"])

    def test_missing_rpm_or_cve_cannot_satisfy_specific_rule(self):
        scan = self.scan(host(items=item(output="No package evidence") + item(cves=())))
        rules, _ = self.rules([rule()])
        assessments, matched = assess(scan, rules)
        self.assertEqual([a.status() for a in assessments], ["open", "open"])
        self.assertFalse(matched)

    def test_whole_finding_coverage_must_be_explicit(self):
        candidate = rule()
        del candidate["cves"]
        with self.assertRaisesRegex(ValueError, 'specify cves'):
            self.rules([candidate])
        del candidate["installed_rpms"]
        candidate["covers_entire_finding"] = True
        rules, _ = self.rules([candidate])
        assessments, _ = assess(self.scan(host(items=item(cves=(), output="A non-RPM finding"))), rules)
        self.assertEqual(assessments[0].status(), "false_positive")

    def test_expired_and_future_rules_are_not_applied(self):
        active, warnings = self.rules([rule(review_after="2026-05-31"), rule(id="future", reviewed_on="2026-06-02")])
        self.assertEqual(active, [])
        self.assertEqual(len(warnings), 2)
        active, _ = self.rules([rule(review_after="2026-06-01")])
        self.assertEqual(len(active), 1)

    def test_invalid_rules_fail_instead_of_broadening_scope(self):
        for change in ({"group": ["compute"]}, {"groups": ["missing"]}, {"evidence": []},
                       {"plugin_ids": [True]}, {"hosts": []}, {"covers_entire_finding": "true"}, {"review_after": 20260101}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.rules([rule(**change)])
        with self.assertRaisesRegex(ValueError, "Duplicate exception"):
            self.rules([rule(), rule()])

    def test_wrong_os_does_not_match(self):
        rules, _ = self.rules([rule(operating_system="Different OS*")])
        assessments, _ = assess(self.scan(host()), rules)
        self.assertEqual(assessments[0].status(), "open")

    def test_missing_os_does_not_match_wildcard_selector(self):
        self.path.write_text(document(host()).replace('Example Linux 10', ''))
        scan = parse_scan(self.path, {})
        rules, _ = self.rules([rule(operating_system="*")])
        assessments, _ = assess(scan, rules)
        self.assertEqual(assessments[0].status(), "open")

    def test_reports_agree_and_include_evidence_without_injecting_markup(self):
        scan = self.scan(host() + host("compute-02"))
        rules, _ = self.rules([rule(reason='<script>alert("x")</script>')])
        assessments, _ = assess(scan, rules)
        data = ReportData(scan, assessments, rules, TODAY, [])
        reports = [render_vulnerabilities(data), render_rpms(data), render_html(data)]
        for report in reports:
            self.assertIn("False positive (documented)", report)
            self.assertIn("Requires review/remediation", report)
            self.assertIn("https://example.invalid/advisory", report)
            self.assertIn("backport", report)
        self.assertNotIn('<script>', reports[2])
        self.assertIn('&lt;script&gt;', reports[2])
        self.assertNotIn('src="http', reports[2])

    def test_duplicate_hosts_and_entity_declarations_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "Duplicate ReportHost"):
            self.scan(host() + host())
        self.path.write_text('<!DOCTYPE x [<!ENTITY example "content">]>' + document(host()))
        with self.assertRaisesRegex(ValueError, "DTD"):
            parse_scan(self.path, {})

    def test_host_split_across_report_host_entries_is_merged(self):
        split = self.scan(host("node-a", item(900001)) + host("node-b", item(900001))
                          + host("node-a", item(900002)) + host("node-a", item(900003)))
        self.assertEqual(list(split.hosts), ["node-a", "node-b"])
        self.assertEqual([(f.host_key, f.plugin_id) for f in split.findings],
                         [("node-a", 900001), ("node-b", 900001), ("node-a", 900002), ("node-a", 900003)])
        self.assertEqual(split.warnings, ["Merged 2 additional ReportHost entries into 1 hosts: "
                                          "entries had identical host properties and no repeated findings"])
        whole = self.scan(host("node-a", item(900001) + item(900002) + item(900003)))
        self.assertEqual(split.hosts["node-a"], whole.hosts["node-a"])
        self.assertEqual([f for f in split.findings if f.host_key == "node-a"], whole.findings)

    def test_merged_entries_keep_credentialed_status_from_any_entry(self):
        for label, first, second, expected in (
                ("later entry", item(900001), item(19506, 0, cves=(), output="Credentialed checks : yes\n"), "yes"),
                ("earlier entry", item(19506, 0, cves=(), output="Credentialed checks : no\n"), item(900001), "no")):
            with self.subTest(label):
                scan = self.scan(host("node-a", first) + host("node-a", second))
                self.assertEqual(scan.hosts["node-a"].credentialed, expected)

    def test_repeated_host_entries_that_are_not_one_split_scan_are_rejected(self):
        cases = {
            "repeated finding": host("node-a", item(900001)) + host("node-a", item(900001)),
            "different host properties": host("node-a", item(900001))
                                         + host("node-a", item(900002)).replace("Example Linux 10", "Example Linux 11"),
            "entry without findings": host("node-a", item(900001)) + host("node-a", ""),
        }
        for label, hosts in cases.items():
            with self.subTest(label), self.assertRaisesRegex(ValueError, "Duplicate ReportHost"):
                self.scan(hosts)
        self.path.write_text('<NessusClientData_v2>'
                             f'<Report name="First scan">{host("node-a", item(900001))}</Report>'
                             f'<Report name="Second scan">{host("node-a", item(900002))}</Report>'
                             '</NessusClientData_v2>', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Duplicate ReportHost"):
            parse_scan(self.path, {})

    def test_empty_scan_is_reportable_with_warning(self):
        scan = self.scan("")
        self.assertEqual(scan.findings, [])
        self.assertIn("no hosts", scan.warnings[0])

    def test_cli_writes_html_and_text_deterministically(self):
        self.scan(host())
        output = self.root / "reports"
        arguments = [str(self.path), "-o", "html", "--output-dir", str(output), "--as-of", TODAY.isoformat()]
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(arguments), 0)
        files = sorted(output.iterdir())
        self.assertEqual([p.name for p in files], ["scan.xml.html", "scan.xml.rpm.txt", "scan.xml.txt"])
        before = {p.name: p.read_bytes() for p in files}
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(arguments), 0)
        self.assertEqual(before, {p.name: p.read_bytes() for p in files})

    def test_invalid_xml_leaves_existing_reports_untouched(self):
        self.path.write_text('<broken')
        output = self.root / "reports"
        output.mkdir()
        report = output / "scan.xml.txt"
        report.write_text("Previous report")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main([str(self.path), "--output-dir", str(output)]), 2)
        self.assertEqual(report.read_text(), "Previous report")

    def test_group_configuration_rejects_unknown_fields(self):
        path = self.root / "config.json"
        path.write_text('{"group": {"compute": ["*"]}}')
        with self.assertRaisesRegex(ValueError, "unknown fields"):
            load_groups(path)

    def test_index_and_details_rank_severity_before_plugin_id(self):
        scan = self.scan(host(items=item(plugin=10, severity=0) + item(plugin=20, severity=1)
                              + item(plugin=30, severity=2) + item(plugin=40, severity=3)
                              + item(plugin=90, severity=4) + item(plugin=80, severity=4))
                         + host("compute-02", item(plugin=30, severity=4)))
        assessments, _ = assess(scan, [])
        data = ReportData(scan, assessments, [], TODAY, [], include_index=True)
        expected = [30, 80, 90, 40, 20, 10]
        self.assertEqual(data.plugin_order(), expected)
        html = render_html(data)
        self.assertEqual([int(pid) for pid in re.findall(r'href="#plugin-(\d+)"', html)], expected)
        self.assertEqual([int(pid) for pid in re.findall(r'<section id="plugin-(\d+)"', html)], expected)
        text = render_vulnerabilities(data)
        self.assertEqual([int(pid) for pid in re.findall(r'^Plugin (\d+):', text, re.M)], expected)

    def test_host_columns_are_naturally_sorted_deduplicated_and_always_visible(self):
        names = ['node10', 'node2', 'node1', 'node20', 'node3', 'node11', 'node4']
        scan = self.scan(''.join(host(name, item() + item()) for name in names))
        assessments, _ = assess(scan, [])
        html = render_html(ReportData(scan, assessments, [], TODAY, []))
        class HostCells(HTMLParser):
            def __init__(self):
                super().__init__()
                self.in_name = False
                self.names = []
            def handle_starttag(self, tag, attrs):
                if tag == 'span' and dict(attrs).get('class') == 'host-name':
                    self.in_name = True
            def handle_endtag(self, tag):
                if tag == 'span':
                    self.in_name = False
            def handle_data(self, value):
                if self.in_name:
                    self.names.append(value)
        cells = HostCells()
        cells.feed(html)
        self.assertEqual(cells.names, ['node1', 'node2', 'node3', 'node4', 'node10', 'node11', 'node20'])
        self.assertNotIn('<details', html)
        self.assertIn('Affected hosts — 7', html)
        self.assertIn('<h3>Scanner details</h3>', html)

    def test_host_column_boundaries_use_longest_name(self):
        for length, columns in ((9, 8), (10, 8), (11, 7), (12, 6), (13, 6), (16, 6), (17, 5),
                                (24, 5), (25, 4), (34, 4), (35, 3), (49, 3), (50, 2)):
            with self.subTest(length=length):
                names = ['short', 'x' * length]
                self.assertEqual(host_column_count(names), columns)
                scan = self.scan(''.join(host(name) for name in names))
                assessments, _ = assess(scan, [])
                html = render_host_table(assessments)
                self.assertIn(f'colspan="{columns}"', html)
                body = html.split('<tbody>')[1].split('</tbody>')[0]
                rows = re.findall(r'<tr>(.*?)</tr>', body)
                self.assertTrue(all(row.count('<td>') == columns for row in rows))
                self.assertEqual(html.count('class="host-name"'), 2)

    def test_mixed_host_assessments_keep_evidence_next_to_rpm_comparison(self):
        scan = self.scan(host('compute-01') + host('compute-02'))
        rules, _ = self.rules([rule()])
        assessments, _ = assess(scan, rules)
        html = render_html(ReportData(scan, assessments, rules, TODAY, []))
        self.assertLess(html.index('<h3>RPM comparison'), html.index('assessment-evidence"><h3>'))
        self.assertLess(html.index('assessment-evidence"><h3>'), html.index('<table class="host-table"'))
        self.assertIn('compute-01</span><span class="host-assessment">False positive (documented)', html)
        self.assertIn('compute-02</span><span class="host-assessment">Requires review/remediation', html)
        self.assertIn('Installed build contains the fixes.', html)

    def test_no_rpm_target_uses_prohibited_symbol_instead_of_package_icon(self):
        scan = self.scan(host(items=item(plugin=900001) + item(plugin=900002, output='No RPM requirement')))
        assessments, _ = assess(scan, [])
        html = render_html(ReportData(scan, assessments, [], TODAY, []))
        rpm = html.split('<section id="plugin-900001"')[1].split('</section>')[0]
        waiting = html.split('<section id="plugin-900002"')[1].split('</section>')[0]
        self.assertIn('aria-label="RPM update available"', rpm)
        self.assertNotIn('\U0001f6c7', rpm)
        self.assertIn('\U0001f6c7 No RPM update available', waiting)
        self.assertNotIn('aria-label="RPM update available"', waiting)


if __name__ == "__main__":
    unittest.main()
