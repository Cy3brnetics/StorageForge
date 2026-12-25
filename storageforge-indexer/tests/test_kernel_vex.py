try:
    import rootguard
except ImportError:      # run as tests.test_x from the project folder
    from tests import rootguard
rootguard.install()      # first, before any import: never as root, never this machine (#32, tests/rootguard.py)
import json
import os
import re
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "security"))
import kernel_vex  # noqa: E402

KERNEL = "6.18.65"
KERNEL_ORG = kernel_vex.KERNEL_CNA_ORG


def record(files, org=KERNEL_ORG):
    affected = [{"product": "Linux", "defaultStatus": "unaffected"}]
    if files is not None:
        affected[0]["programFiles"] = files
    return {"cveMetadata": {"assignerShortName": "Linux"}, "containers": {"cna": {"providerMetadata": {"orgId": org}, "affected": affected}}}


def versions(vers, files=None):
    rec = record(files)
    rec["containers"]["cna"]["affected"].append({"product": "Linux", "defaultStatus": "affected", "versions": vers})
    return rec


def match(vid, related=(), version=KERNEL, name="linux-kernel"):
    return {
        "vulnerability": {"id": vid},
        "relatedVulnerabilities": [{"id": r} for r in related],
        "artifact": {"name": name, "version": version, "purl": "pkg:generic/linux-kernel@" + version + "?x=1"},
    }


RECORDS = {
    "CVE-2025-0001": record(["net/sched/sch_api.c"]),
    "CVE-2025-0002": record(["kernel/fork.c", "net/core/dev.c"]),
    "CVE-2025-0003": record(["include/linux/skbuff.h"]),
    "CVE-2025-0015": record(["include/linux/sched.h"]),
    "CVE-2025-0005": record(["drivers/virtio/virtio_ring.c"]),
    "CVE-2025-0006": record(["net/core/dev.c", "include/net/x.h"]),
    "CVE-2025-0007": record([]),
    "CVE-2025-0010": record(["kernel/sched/fair.c"]),
    "CVE-2025-0011": record(["include/net/x.h", "net/core/neigh.c"]),
    "CVE-2025-0012": record(["net/Makefile", "net/Kconfig"]),
    "CVE-2025-0013": record(["net/Makefile", "net/ipv4/tcp.c"]),
    "CVE-2025-0014": record(["Documentation/foo.rst", "include/net/x.h"]),
    "CVE-2025-0008": record(["net/x.c"], org="other"),
    "CVE-2025-0009": record(["kernel/sched/fair.c"]),
}
GRYPE = {"matches": [
    match("CVE-2025-0001"), match("CVE-2025-0002"), match("CVE-2025-0003"), match("CVE-2025-0015"), match("CVE-2025-0004"), match("CVE-2025-0005"),
    match("CVE-2025-0006"), match("CVE-2025-0007"), match("CVE-2025-0008"), match("CVE-2025-0009"), match("CVE-2025-0010"),
    match("CVE-2025-0011"), match("CVE-2025-0012"), match("CVE-2025-0013"), match("CVE-2025-0014"),
    match("GHSA-aaaa-bbbb-cccc", related=["CVE-2025-0001"]),
    match("CVE-2025-0001", name="openssl"),
]}
X86 = {"kernel/fork.c", "include/linux/sched.h", "arch/x86/kernel/setup.c", "drivers/virtio/virtio_ring.c", "kernel/sched/core.c",
       "kernel/sched/fair.c", "include/net/y.h"}
ARM = {"kernel/fork.c", "net/core/dev.c", "arch/arm64/kernel/setup.c", "include/net/x.h"}


def fetch(cve, vulns=None, cache=None):
    return RECORDS.get(cve)


class KernelVex(unittest.TestCase):
    def run_build(self, objs=None, grype=GRYPE):
        return kernel_vex.build(grype, objs or {"x86_64": X86, "arm64": ARM}, KERNEL, timestamp="2026-11-26T00:00:00Z", fetch=fetch)

    def test_decisions(self):
        doc, kept = self.run_build()
        got = {s["vulnerability"]["name"] for s in doc["statements"]}
        # 0003 is a header no compiled object included; 0011 and 0014 name a header that arm64 compiled, so they stay visible
        self.assertEqual(got, {"CVE-2025-0001", "GHSA-aaaa-bbbb-cccc", "CVE-2025-0003", "CVE-2025-0013"})
        why = dict(kept)
        self.assertIn("kernel/fork.c", why["CVE-2025-0002"])
        self.assertIn("include/linux/sched.h", why["CVE-2025-0015"])
        self.assertIn("no record", why["CVE-2025-0004"])
        self.assertIn("virtio_ring.c", why["CVE-2025-0005"])
        self.assertIn("include/net/x.h", why["CVE-2025-0006"])
        self.assertIn("no programFiles", why["CVE-2025-0007"])
        self.assertIn("not from the kernel CNA", why["CVE-2025-0008"])
        self.assertIn("kernel/sched/fair.c", why["CVE-2025-0009"])
        self.assertIn("kernel/sched/fair.c", why["CVE-2025-0010"])
        self.assertIn("no compiled-type file", why["CVE-2025-0012"])
        self.assertIn("include/net/x.h", why["CVE-2025-0014"])
        self.assertIn("include/net/x.h", why["CVE-2025-0011"])

    def test_included_c_file_counts(self):
        # fair.c has no object of its own; it is in the sources list because core.c's build included it
        ok, _, why = kernel_vex.decide("c", RECORDS["CVE-2025-0009"], {"x86_64": X86})
        self.assertFalse(ok)
        self.assertIn("fair.c", why)

    def test_absent_header_with_absent_c(self):
        ok, files, _ = kernel_vex.decide("c", record(["net/x.c", "include/net/z.h"]), {"a": X86})
        self.assertTrue(ok)
        self.assertEqual(files, ["net/x.c", "include/net/z.h"])
        self.assertFalse(kernel_vex.decide("c", record(["net/x.c", "include/linux/sched.h"]), {"a": X86})[0])

    def test_makefile_only_and_ignored_noncompiled(self):
        self.assertFalse(kernel_vex.decide("c", record(["net/Makefile"]), {"a": X86})[0])
        ok, files, _ = kernel_vex.decide("c", record(["net/Makefile", "net/ipv4/tcp.c"]), {"a": X86})
        self.assertTrue(ok)
        self.assertEqual(files, ["net/ipv4/tcp.c"])

    def test_present_in_one_architecture_only(self):
        rec = record(["net/core/dev.c"])
        self.assertTrue(kernel_vex.decide("c", rec, {"x86_64": X86})[0])
        self.assertFalse(kernel_vex.decide("c", rec, {"x86_64": X86, "arm64": ARM})[0])

    def test_statement_content(self):
        doc, _ = self.run_build()
        st = [s for s in doc["statements"] if s["vulnerability"]["name"] == "CVE-2025-0001"][0]
        self.assertEqual(st["status"], "not_affected")
        self.assertEqual(st["justification"], "vulnerable_code_not_present")
        self.assertIn("net/sched/sch_api.c", st["impact_statement"])
        self.assertIn("None of those files is compiled", st["impact_statement"])
        ids = [p["@id"] for p in st["products"]]
        self.assertEqual(ids[0], "pkg:generic/linux-kernel@" + KERNEL)
        self.assertIn("pkg:generic/linux-kernel@6.18.65?x=1", ids)
        alias = [s for s in doc["statements"] if s["vulnerability"]["name"].startswith("GHSA")][0]
        self.assertEqual(alias["vulnerability"]["aliases"], ["CVE-2025-0001"])

    def test_only_not_affected_and_other_packages_ignored(self):
        doc, kept = self.run_build()
        self.assertTrue(all(s["status"] == "not_affected" for s in doc["statements"]))
        self.assertEqual(len(doc["statements"]), 4)
        self.assertEqual(len(kept), 12)

    def test_wrong_kernel_version_stays_visible(self):
        doc, kept = self.run_build(grype={"matches": [match("CVE-2025-0001", version="6.1.0")]})
        self.assertEqual(doc["statements"], [])
        self.assertIn("6.1.0", kept[0][1])

    def test_openvex_shape(self):
        doc, _ = self.run_build()
        for key in ("@context", "@id", "author", "timestamp", "statements"):
            self.assertIn(key, doc)
        self.assertEqual(doc["@context"], "https://openvex.dev/ns/v0.2.0")
        self.assertTrue(doc["@id"].endswith("linux-kernel-" + KERNEL))
        self.assertRegex(doc["timestamp"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        for s in doc["statements"]:
            self.assertTrue(s["products"] and s["vulnerability"]["name"])
        json.dumps(doc)

    def test_version_compare(self):
        self.assertEqual(kernel_vex.cmp_version((6, 18, 9), (6, 18, 27)), -1)
        self.assertEqual(kernel_vex.cmp_version((6, 18), (6, 18, 0)), 0)
        self.assertEqual(kernel_vex.cmp_version((7, 1), (6, 18, 65)), 1)

    def test_branch_fixed_before_ours(self):
        rec = versions([{"version": "6.14", "status": "affected"}, {"version": "6.18.27", "lessThanOrEqual": "6.18.*", "status": "unaffected", "versionType": "semver"}])
        verdict = kernel_vex.branch_verdict(rec, KERNEL)
        self.assertEqual(verdict[0], "fixed")
        self.assertIn("6.18.27", verdict[1])
        rec = versions([{"version": "6.18.9", "lessThanOrEqual": "6.18.*", "status": "unaffected", "versionType": "semver"}])
        self.assertEqual(kernel_vex.branch_verdict(rec, KERNEL)[0], "fixed")

    def test_branch_fix_after_ours_is_no_statement(self):
        rec = versions([{"version": "6.14", "status": "affected"}, {"version": "6.18.70", "lessThanOrEqual": "6.18.*", "status": "unaffected", "versionType": "semver"}])
        self.assertIsNone(kernel_vex.branch_verdict(rec, KERNEL))
        rec = versions([{"version": "6.18.1", "lessThan": "6.18.70", "status": "affected", "versionType": "semver"}])
        self.assertIsNone(kernel_vex.branch_verdict(rec, KERNEL))
        rec = versions([{"version": "6.14", "status": "affected"}, {"version": "6.19.12", "lessThanOrEqual": "6.19.*", "status": "unaffected", "versionType": "semver"}])
        self.assertIsNone(kernel_vex.branch_verdict(rec, KERNEL))

    def test_introduced_after_ours(self):
        rec = versions([{"version": "6.19", "status": "affected"}, {"version": "0", "lessThan": "6.19", "status": "unaffected", "versionType": "semver"}])
        verdict = kernel_vex.branch_verdict(rec, KERNEL)
        self.assertEqual(verdict[0], "not_affected")
        self.assertIn("introduced in 6.19, after 6.18.65", verdict[1])
        rec = versions([{"version": "7.0", "status": "affected"}])
        self.assertEqual(kernel_vex.branch_verdict(rec, KERNEL)[0], "not_affected")

    def test_build_uses_branch_data_and_never_affected(self):
        records = {
            "CVE-2025-0101": versions([{"version": "6.14", "status": "affected"}, {"version": "6.18.27", "lessThanOrEqual": "6.18.*", "status": "unaffected", "versionType": "semver"}], ["mm/filemap.c"]),
            "CVE-2025-0102": versions([{"version": "6.19", "status": "affected"}], ["mm/filemap.c"]),
            "CVE-2025-0103": versions([{"version": "6.14", "status": "affected"}], ["mm/filemap.c"]),
        }
        grype = {"matches": [match(c) for c in records]}
        srcs = {"a": {"mm/filemap.c"}}
        doc, kept = kernel_vex.build(grype, srcs, KERNEL, timestamp="2026-11-26T00:00:00Z", fetch=lambda c, v=None, k=None: records[c])
        by = {s["vulnerability"]["name"]: s for s in doc["statements"]}
        self.assertEqual(by["CVE-2025-0101"]["status"], "fixed")
        self.assertNotIn("justification", by["CVE-2025-0101"])
        self.assertIn("6.18.27", by["CVE-2025-0101"]["status_notes"])
        self.assertEqual(by["CVE-2025-0102"]["status"], "not_affected")
        self.assertIn("introduced in 6.19", by["CVE-2025-0102"]["impact_statement"])
        self.assertNotIn("CVE-2025-0103", by)
        self.assertEqual([k[0] for k in kept], ["CVE-2025-0103"])
        self.assertNotIn("affected", {s["status"] for s in doc["statements"]})

    def test_manual_fallback(self):
        manual = {"CVE-2018-1001": {"files": ["net/ipv4/tcp_input.c"], "source": "https://git.kernel.org/x"},
                  "CVE-2018-1002": {"files": ["kernel/fork.c"], "source": "https://git.kernel.org/y"}}
        grype = {"matches": [match("CVE-2018-1001"), match("CVE-2018-1002"), match("CVE-2018-1003")]}
        doc, kept = kernel_vex.build(grype, {"a": X86}, KERNEL, timestamp="t", fetch=lambda c, v=None, k=None: None, manual=manual)
        self.assertEqual([s["vulnerability"]["name"] for s in doc["statements"]], ["CVE-2018-1001"])
        self.assertIn("https://git.kernel.org/x", doc["statements"][0]["impact_statement"])
        self.assertEqual(dict(kept)["CVE-2018-1002"].split(" ")[0], "compiled")
        self.assertIn("no record", dict(kept)["CVE-2018-1003"])

    def manual(self, entry, rec=None, srcs=None, kernel=KERNEL):
        """(statement or None, reason) for one CVE with this entry in the manual list and this record in the CNA's."""
        doc, kept = kernel_vex.build({"matches": [match("CVE-2018-1001", version=kernel)]}, srcs or {"a": X86, "b": ARM}, kernel, timestamp="t",
                                     fetch=lambda c, v=None, k=None: rec, manual={"CVE-2018-1001": dict(entry, source="https://git.kernel.org/x")})
        return (doc["statements"] or [None])[0], dict(kept).get("CVE-2018-1001", "")

    def test_manual_folder(self):
        self.assertEqual(self.manual({"files": ["net/smc/"]})[0]["justification"], "vulnerable_code_not_present")
        st, why = self.manual({"files": ["net/core/"]})
        self.assertIsNone(st)
        self.assertEqual(why, "compiled in: net/core/ (b)")

    def test_manual_fixed_in(self):
        st, _ = self.manual({"files": ["kernel/fork.c"], "fixed_in": "5.5"})
        self.assertEqual(st["status"], "fixed")
        self.assertIn("https://git.kernel.org/x", st["status_notes"])
        self.assertIsNone(self.manual({"files": ["kernel/fork.c"], "fixed_in": "6.19"})[0])

    def test_manual_present_explains_every_file_the_build_read(self):
        files = ["include/net/x.h", "include/linux/sched.h", "net/ipv4/tcp.c"]
        both = {"include/net/x.h": "a prototype", "include/linux/sched.h": "a field"}
        st, _ = self.manual({"files": files, "present": both}, record(files))
        self.assertEqual(st["justification"], "vulnerable_code_not_present")
        self.assertIn("None of net/ipv4/tcp.c is", st["impact_statement"])
        self.assertIn("include/net/x.h is read by the build: a prototype.", st["impact_statement"])
        st, why = self.manual({"files": files, "present": {"include/net/x.h": "a prototype"}}, record(files))
        self.assertIsNone(st)
        self.assertEqual(why, "compiled in: include/linux/sched.h (a)")

    def test_manual_present_needs_an_absent_source_file(self):
        present = {"include/net/x.h": "a prototype"}
        for files in (["include/net/x.h"], ["include/net/x.h", "include/net/z.h"], ["include/net/x.h", "tools/testing/x.c"]):
            self.assertIsNone(self.manual({"files": files, "present": present}, record(files))[0], files)

    def test_manual_present_lapses_when_the_record_changes(self):
        files = ["include/net/x.h", "net/ipv4/tcp.c"]
        entry = {"files": files, "present": {"include/net/x.h": "a prototype"}}
        self.assertIsNotNone(self.manual(entry, record(files))[0])
        st, why = self.manual(entry, record([*files, "net/ipv4/udp.c"]))
        self.assertIsNone(st)
        self.assertIn("not the one decided by hand", why)

    def test_manual_without_present_does_not_answer_for_a_record(self):
        files = ["include/net/x.h", "net/ipv4/tcp.c"]
        self.assertIsNone(self.manual({"files": ["net/ipv4/tcp.c"]}, record(files))[0])
        self.assertIsNone(self.manual({"files": files, "fixed_in": "5.5"}, record(files))[0])

    def test_cli_with_local_checkout(self):
        with tempfile.TemporaryDirectory() as d:
            vulns = os.path.join(d, "vulns")
            os.makedirs(os.path.join(vulns, "cve", "published", "2025"))
            with open(os.path.join(vulns, "cve", "published", "2025", "CVE-2025-0001.json"), "w") as fh:
                json.dump(RECORDS["CVE-2025-0001"], fh)
            paths = {}
            for name, content in (("a.txt", "\n".join(sorted(X86))), ("b.txt", "\n".join(sorted(ARM)))):
                paths[name] = os.path.join(d, name)
                with open(paths[name], "w") as fh:
                    fh.write(content + "\n")
            gp = os.path.join(d, "g.json")
            with open(gp, "w") as fh:
                json.dump({"matches": [match("CVE-2025-0001"), match("CVE-2025-0002")]}, fh)
            out = os.path.join(d, "vex.json")
            rc = kernel_vex.main(["--grype", gp, "--sources", paths["a.txt"], "--sources", paths["b.txt"], "--kernel", KERNEL,
                                  "--out", out, "--vulns", vulns])
            self.assertEqual(rc, 0)
            with open(out) as fh:
                doc = json.load(fh)
            self.assertEqual([s["vulnerability"]["name"] for s in doc["statements"]], ["CVE-2025-0001"])


class SqliteFindings(unittest.TestCase):
    def test_no_query_uses_match(self):
        """.grype.yaml leaves out CVE-2026-154739 and CVE-2026-154740 because no query of ours is an FTS5 MATCH. One that is needs them
        decided again (or a fixed SQLite, and the entries taken out)."""
        package = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "storageforge_index")
        found = []
        for folder, _, names in os.walk(package):
            for name in names:
                if name.endswith((".py", ".sql")):
                    with open(os.path.join(folder, name), encoding="utf-8") as fh:
                        found += [f"{name}: {line.strip()}" for line in fh if re.search(r"\bMATCH\s*(?:[:?'\"]|\{)|\bfile_fts\s*(?:=|\()\s*[:?'\"]|pgsz", line)]
        self.assertEqual(found, [])


if __name__ == "__main__":
    unittest.main()
