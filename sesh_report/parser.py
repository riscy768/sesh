"""Read Nessus v2 exports incrementally without network lookups."""

from collections import Counter
from dataclasses import replace
import fnmatch
from datetime import date, datetime, timezone
import hashlib
import re
import xml.etree.ElementTree as ET
from pathlib import Path

from .config import web_url
from .models import Finding, Host, PackageIssue, Scan

RPM_PAIR = re.compile(r"Remote package installed\s*:\s*([^\r\n]+)\s*\r?\n\s*Should be\s*:\s*([^\r\n]+)", re.IGNORECASE)


def parse_packages(output: str) -> tuple[PackageIssue, ...]:
    return tuple(sorted({PackageIssue(a.strip(), b.strip()) for a, b in RPM_PAIR.findall(output)},
                        key=lambda p: (p.installed, p.required)))


def parse_scan_date(props: dict) -> tuple[date | None, bool]:
    """Prefer the scanner's calendar date; label epoch-only fallback dates as UTC."""
    if props.get("HOST_START"):
        try:
            return datetime.strptime(props["HOST_START"], "%a %b %d %H:%M:%S %Y").date(), False
        except ValueError:
            pass
    if props.get("HOST_START_TIMESTAMP"):
        try:
            return datetime.fromtimestamp(int(props["HOST_START_TIMESTAMP"]), timezone.utc).date(), True
        except (ValueError, OverflowError, OSError):
            pass
    return None, False


def parse_scan(path: Path, groups: dict[str, tuple[str, ...]]) -> Scan:
    scan = Scan(source=path.name)
    # Reuse repeated text rather than keeping a copy of shared plugin metadata per host.
    text_cache: dict[str, str] = {}

    def shared(value: str) -> str:
        return text_cache.setdefault(value, value)

    # Some exports split one host's findings across several ReportHost entries. Per host, remember
    # where it was first seen (report, host-property digest) and which findings it already holds.
    origins: dict[str, tuple[int, bytes]] = {}
    finding_keys: dict[str, set[tuple[str, str, str]]] = {}
    merged: Counter[str] = Counter()

    with path.open("rb") as source:
        # Nessus exports do not require DTDs. Reject declarations before parsing.
        tail = b""
        while chunk := source.read(65536):
            sample = (tail + chunk).replace(b"\x00", b"").upper()
            if b"<!DOCTYPE" in sample or b"<!ENTITY" in sample:
                raise ValueError("DTD and entity declarations are not supported in Nessus exports")
            tail = chunk[-32:]
        source.seek(0)
        stack = []
        for event, element in ET.iterparse(source, events=("start", "end")):
            if event == "start":
                if not stack and element.tag != "NessusClientData_v2":
                    raise ValueError("Expected a NessusClientData_v2 XML export")
                stack.append(element)
                if element.tag == "Report":
                    scan.report_names.append(element.get("name", "Unnamed scan"))
                continue
            if element.tag == "ReportHost":
                name = element.get("name", "").strip()
                if not name:
                    raise ValueError("ReportHost is missing its name")
                props = {tag.get("name"): (tag.text or "").strip() for tag in element.findall("./HostProperties/tag")}
                keys = {(item.get("pluginID", ""), item.get("port", ""), item.get("protocol", "")) for item in element.findall("ReportItem")}
                origin = (len(scan.report_names), hashlib.sha256(repr(sorted(props.items(), key=repr)).encode()).digest())
                continuation = name in scan.hosts
                if continuation:
                    # A repeated name is the same scan split across entries only if it is in the same
                    # Report with identical host properties and no repeated finding; otherwise it is
                    # a separate scan and is rejected.
                    if origin != origins[name] or not keys or not keys.isdisjoint(finding_keys[name]):
                        raise ValueError(f"Duplicate ReportHost {name!r}; split repeated scan reports into separate files")
                    finding_keys[name] |= keys
                    merged[name] += 1
                else:
                    origins[name], finding_keys[name] = origin, keys
                aliases = tuple(sorted({name} | {props[k] for k in ("host-ip", "host-fqdn", "hostname", "netbios-name") if props.get(k)}))
                host_groups = tuple(sorted(g for g, patterns in groups.items()
                                           if any(fnmatch.fnmatchcase(alias.casefold(), pattern.casefold()) for alias in aliases for pattern in patterns)))
                credentialed = "unknown"
                for item in element.findall("ReportItem"):
                    def value(tag: str) -> str:
                        return (item.findtext(tag) or "").strip()

                    try:
                        plugin_id, severity = int(item.attrib["pluginID"]), int(item.attrib["severity"])
                    except (KeyError, ValueError) as error:
                        raise ValueError(f"{name}: ReportItem requires numeric pluginID and severity") from error
                    if severity not in range(5) or plugin_id <= 0:
                        raise ValueError(f"{name}: invalid severity or plugin ID")
                    output = value("plugin_output")
                    if plugin_id == 19506:
                        match = re.search(r"(?:Credentialed checks|Credentialed_Scan)\s*:\s*(yes|no|true|false)", output, re.IGNORECASE)
                        if match:
                            credentialed = "yes" if match[1].lower() in {"yes", "true"} else "no"
                    packages = parse_packages(output)
                    markers = len(re.findall(r"Remote package installed\s*:", output, re.IGNORECASE))
                    packages_complete = markers == len(RPM_PAIR.findall(output))
                    if not packages_complete:
                        scan.warnings.append(f"{name}, plugin {plugin_id}: some RPM requirements could not be parsed; incomplete evidence retained")
                    links = {line.strip() for node in item.findall("see_also") for line in (node.text or "").splitlines() if web_url(line.strip())}
                    scan.findings.append(Finding(
                        host_key=name, plugin_id=plugin_id, name=shared(item.get("pluginName", "Unnamed plugin")),
                        severity=severity, risk_factor=shared(value("risk_factor")),
                        cves=tuple(sorted({(node.text or "").strip() for node in item.findall("cve") if (node.text or "").strip()})),
                        links=tuple(shared(link) for link in sorted(links)), synopsis=shared(value("synopsis")),
                        solution=shared(value("solution")), packages=packages, output=shared(output),
                        port=item.get("port", ""), protocol=item.get("protocol", ""), service=item.get("svc_name", ""),
                        packages_complete=packages_complete))
                if continuation:
                    # Only a chunk that resolves the credentialed status can change the host record.
                    if scan.hosts[name].credentialed == "unknown":
                        scan.hosts[name] = replace(scan.hosts[name], credentialed=credentialed)
                else:
                    scan_date, scan_date_utc = parse_scan_date(props)
                    if scan_date is None and (props.get("HOST_START") or props.get("HOST_START_TIMESTAMP")):
                        scan.warnings.append(f"{name}: scan start date could not be parsed")
                    scan.hosts[name] = Host(name, name, aliases, props.get("operating-system", ""), host_groups,
                                           credentialed, scan_date, scan_date_utc)
                # Drop the completed host, including its large software inventory XML.
                stack[-2].remove(element)
                element.clear()
            elif element.tag == "Policy":
                stack[-2].remove(element)
                element.clear()
            stack.pop()
    if merged:
        scan.warnings.append(f"Merged {sum(merged.values())} additional ReportHost entries into {len(merged)} hosts: "
                             "entries had identical host properties and no repeated findings")
    if not scan.report_names:
        raise ValueError("The export contains no Report element")
    if not scan.hosts:
        scan.warnings.append("The scan contains no hosts")
    return scan
