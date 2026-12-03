"""Range-scoped mutual-recognition rules.

These tests pin the five rules from the assessment contract:

* a recognition authorization may be limited to a calibration range;
* the range must fully cover the pre-certificate signal envelope with both
  closed endpoints counted;
* every edge of one recognition chain must cover that same envelope;
* a step's evidence lists only the authorization routes that support its
  range (a lab may hold narrow and wide authorizations at once);
* complementary half-range authorizations are never stitched into one
  full-range endorsement.
"""

import json
import threading
import unittest
from decimal import Decimal
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from measureaccord.api import Server


WINDOW_FROM = "2026-01-01T00:00:00Z"
WINDOW_UNTIL = "2027-01-01T00:00:00Z"
AT = "2026-06-02T00:00:00Z"


def recognition(id, acceptor, issuer, min=None, max=None, unit=None,
                dimension="temperature"):
    body = {
        "id": id,
        "acceptor": acceptor,
        "issuer": issuer,
        "dimension": dimension,
        "from": WINDOW_FROM,
        "until": WINDOW_UNTIL,
    }
    if min is not None:
        body["min"] = min
    if max is not None:
        body["max"] = max
    if unit is not None:
        body["unit"] = unit
    return body


class RecognitionRangeScenarios(unittest.TestCase):
    def setUp(self):
        import tempfile

        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "catalog.sqlite"
        self.server = Server(("127.0.0.1", 0), self.database)
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.02}
        )
        self.thread.start()
        self.addCleanup(self.stop, self.server, self.thread)
        self.post_ok("labs", {"id": "auditor", "name": "Auditor Metrology"})
        self.post_ok("labs", {"id": "issuer", "name": "Issuer Calibration"})
        self.post_ok("labs", {"id": "mid", "name": "Middle Standards"})
        self.post_ok("instruments", {"id": "sensor", "lab": "auditor", "unit": "K",
                                     "min": "200", "max": "400"})
        self.post_ok("instruments", {"id": "standard", "lab": "issuer", "unit": "K",
                                     "min": "200", "max": "400"})
        self.post_ok("instruments", {"id": "middle", "lab": "mid", "unit": "K",
                                     "min": "200", "max": "400"})
        self.post_ok("certificates", {
            "id": "C1", "source": "sensor", "target": "standard", "issuer": "issuer",
            "input_unit": "K", "output_unit": "K", "min": "200", "max": "400",
            "scale": "1", "offset": "0", "standard_uncertainty": "0.01",
            "from": WINDOW_FROM, "until": WINDOW_UNTIL,
        })
        self.post_ok("readings", {
            "id": "R1", "instrument": "sensor", "unit": "K",
            "value": "293.15", "standard_uncertainty": "0.10",
            "observed_at": "2026-06-01T08:00:00Z",
        })

    @staticmethod
    def stop(server, thread):
        if thread.is_alive():
            server.shutdown()
            thread.join(timeout=3)
            server.server_close()

    def call(self, route, body=None):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json"} if data is not None else {}
        request = Request(f"http://127.0.0.1:{self.server.server_port}/{route}",
                         data, headers)
        try:
            response = urlopen(request, timeout=5)
        except HTTPError as exc:
            response = exc
        with response:
            return response.status, json.load(response)

    def post_ok(self, resource, body):
        status, result = self.call(resource, body)
        self.assertEqual(status, 201, result)
        return result

    def preview(self, **changes):
        query = {"reading": "R1", "target": "standard", "acceptor": "auditor", "at": AT}
        query.update(changes)
        status, result = self.call("assessments/preview", query)
        self.assertEqual(status, 200, result)
        return result

    def first_step(self, result, certificate="C1"):
        path = next(p for p in result["paths"] if certificate in p["certificates"])
        return path, next(s for s in path["steps"] if s["certificate"] == certificate)

    # Rule 2: the range must cover the whole pre-certificate envelope and the
    # closed endpoints are included.
    def test_exact_envelope_endpoints_are_covered(self):
        self.post_ok("recognitions",
                     recognition("r-exact", "auditor", "issuer",
                                 min="293.05", max="293.25"))
        result = self.preview()
        self.assertEqual(result["status"], "UNIQUE_PATH", result)
        _, step = self.first_step(result)
        self.assertEqual(step["recognition_paths"], [["r-exact"]])
        self.assertEqual(step["input"]["min"], "293.05")
        self.assertEqual(step["input"]["max"], "293.25")

    def test_lower_closed_endpoint_just_outside_rejects(self):
        self.post_ok("recognitions",
                     recognition("r-low-edge", "auditor", "issuer",
                                 min="293.06", max="293.25"))
        result = self.preview()
        self.assertEqual(result["status"], "NO_EVIDENCE", result)
        self.assertEqual(result["reason"], "no_admissible_path")
        self.assertIn(
            {"prefix": [], "certificate": "C1", "reason": "recognition_range_exceeded"},
            result["rejections"],
        )

    def test_upper_closed_endpoint_just_outside_rejects(self):
        self.post_ok("recognitions",
                     recognition("r-high-edge", "auditor", "issuer",
                                 min="293.05", max="293.24"))
        result = self.preview()
        self.assertEqual(result["status"], "NO_EVIDENCE", result)
        self.assertIn(
            {"prefix": [], "certificate": "C1", "reason": "recognition_range_exceeded"},
            result["rejections"],
        )

    # Rule 3 + rule 4 at chain level: every edge of every listed chain must
    # cover the envelope; parallel wide/narrow edges never cross-compose.
    def test_every_chain_level_must_cover_and_only_wide_chain_listed(self):
        self.post_ok("recognitions",
                     recognition("r-am-wide", "auditor", "mid",
                                 min="293.05", max="293.25"))
        self.post_ok("recognitions",
                     recognition("r-am-narrow", "auditor", "mid",
                                 min="293.10", max="293.20"))
        self.post_ok("recognitions",
                     recognition("r-mi-wide", "mid", "issuer",
                                 min="293.05", max="293.25"))
        self.post_ok("recognitions",
                     recognition("r-mi-narrow", "mid", "issuer",
                                 min="293.10", max="293.20"))
        result = self.preview()
        self.assertEqual(result["status"], "UNIQUE_PATH", result)
        _, step = self.first_step(result)
        self.assertEqual(step["recognition_paths"],
                         [["r-am-wide", "r-mi-wide"]])

    # Rule 4 for parallel direct authorizations from the same issuer: the
    # evidence lists only the route whose range supports this step.
    def test_same_issuer_wide_and_narrow_authorizations(self):
        self.post_ok("recognitions",
                     recognition("r-wide", "auditor", "issuer",
                                 min="280", max="310"))
        self.post_ok("recognitions",
                     recognition("r-narrow", "auditor", "issuer",
                                 min="293.10", max="293.20"))
        result = self.preview()
        self.assertEqual(result["status"], "UNIQUE_PATH", result)
        self.assertEqual(len(result["paths"]), 1)
        _, step = self.first_step(result)
        self.assertEqual(step["recognition_paths"], [["r-wide"]])

        # The filtered evidence is what gets issued and replayed.
        status, proof = self.call("proofs", {
            "reading": "R1", "target": "standard", "acceptor": "auditor", "at": AT})
        self.assertEqual(status, 201, proof)
        self.assertEqual(proof["assessment"], result)
        status, verified = self.call(f"proofs/{proof['id']}/verify")
        self.assertEqual(status, 200, verified)
        self.assertTrue(verified["digest_matches"], verified)
        self.assertTrue(verified["replay_matches"], verified)
        self.assertTrue(verified["valid"], verified)

    # Rule 5: two authorizations covering complementary halves of the input
    # envelope must not combine into a full-range endorsement.
    def test_complementary_half_ranges_are_not_stitched(self):
        self.post_ok("recognitions",
                     recognition("r-low-half", "auditor", "issuer",
                                 min="280", max="293.15"))
        self.post_ok("recognitions",
                     recognition("r-high-half", "auditor", "issuer",
                                 min="293.15", max="310"))
        result = self.preview()
        self.assertEqual(result["status"], "NO_EVIDENCE", result)
        self.assertEqual(result["reason"], "no_admissible_path")
        self.assertEqual(result["paths"], [])
        self.assertIn(
            {"prefix": [], "certificate": "C1", "reason": "recognition_range_exceeded"},
            result["rejections"],
        )

        # A single authorization that itself covers the whole envelope works;
        # the two half routes remain in the catalog but stay filtered out.
        self.post_ok("recognitions",
                     recognition("r-full", "auditor", "issuer",
                                 min="280", max="310"))
        widened = self.preview()
        self.assertEqual(widened["status"], "UNIQUE_PATH", widened)
        _, step = self.first_step(widened)
        self.assertEqual(step["recognition_paths"], [["r-full"]])

    # Ranges may be stated in any unit of the recognition dimension.
    def test_range_unit_is_converted_to_canonical(self):
        self.post_ok("recognitions",
                     recognition("r-degc-edge", "auditor", "issuer",
                                 min="16.9", max="20.1", unit="degC"))
        result = self.preview()
        self.assertEqual(result["status"], "UNIQUE_PATH", result)
        _, step = self.first_step(result)
        self.assertEqual(step["recognition_paths"], [["r-degc-edge"]])

    def test_range_unit_conversion_miss(self):
        self.post_ok("recognitions",
                     recognition("r-degc-narrow", "auditor", "issuer",
                                 min="17", max="20", unit="degC"))
        result = self.preview()
        self.assertEqual(result["status"], "NO_EVIDENCE", result)
        self.assertIn(
            {"prefix": [], "certificate": "C1", "reason": "recognition_range_exceeded"},
            result["rejections"],
        )

    # A recognition without a range remains an unrestricted authorization.
    def test_unrestricted_recognition_is_backward_compatible(self):
        self.post_ok("recognitions",
                     recognition("r-plain", "auditor", "issuer"))
        result = self.preview()
        self.assertEqual(result["status"], "UNIQUE_PATH", result)
        _, step = self.first_step(result)
        self.assertEqual(step["recognition_paths"], [["r-plain"]])

    def test_recognition_range_input_validation(self):
        base = {"acceptor": "auditor", "issuer": "issuer", "dimension": "temperature",
                "from": WINDOW_FROM, "until": WINDOW_UNTIL}
        bad_bodies = [
            {"id": "r-order", **base, "min": "300", "max": "200"},
            {"id": "r-min-only", **base, "min": "100"},
            {"id": "r-max-only", **base, "max": "200"},
            {"id": "r-bad-decimal", **base, "min": "abc", "max": "200"},
            {"id": "r-unit-dimension", **base, "unit": "m", "min": "0", "max": "1"},
            {"id": "r-unknown-field", **base, "min": "1", "max": "2", "bogus": True},
        ]
        for body in bad_bodies:
            status, result = self.call("recognitions", body)
            self.assertEqual(status, 400, (body["id"], status, result))

    # The coverage envelope is the one immediately before THAT certificate,
    # not the original reading envelope and not a downstream envelope.
    def test_range_uses_pre_certificate_envelope_on_each_step(self):
        self.post_ok("certificates", {
            "id": "C-MID", "source": "sensor", "target": "middle", "issuer": "mid",
            "input_unit": "K", "output_unit": "K", "min": "200", "max": "400",
            "scale": "1", "offset": "10", "standard_uncertainty": "0.01",
            "from": WINDOW_FROM, "until": WINDOW_UNTIL,
        })
        self.post_ok("certificates", {
            "id": "C-REF", "source": "middle", "target": "standard", "issuer": "issuer",
            "input_unit": "K", "output_unit": "K", "min": "200", "max": "400",
            "scale": "1", "offset": "0", "standard_uncertainty": "0.01",
            "from": WINDOW_FROM, "until": WINDOW_UNTIL,
        })
        # r-am covers the first step envelope E0 = [293.05, 293.25].
        self.post_ok("recognitions",
                     recognition("r-am", "auditor", "mid", min="290", max="310"))
        # r-ai covers the second step's input envelope E1 after C-MID shifts
        # the value by +10 K and propagates uncertainty.
        self.post_ok("recognitions",
                     recognition("r-ai", "auditor", "issuer", min="303.0", max="303.3"))

        result = self.preview()
        self.assertEqual(result["status"], "UNIQUE_PATH", result)
        path = next(p for p in result["paths"] if p["certificates"] == ["C-MID", "C-REF"])
        self.assertEqual([s["certificate"] for s in path["steps"]], ["C-MID", "C-REF"])
        self.assertEqual(path["steps"][0]["recognition_paths"], [["r-am"]])
        second_input = path["steps"][1]["input"]
        self.assertEqual(second_input["value"], "303.15")
        self.assertLess(Decimal(second_input["min"]), Decimal("303.05"))
        self.assertGreater(Decimal(second_input["max"]), Decimal("303.25"))
        self.assertEqual(path["steps"][1]["recognition_paths"], [["r-ai"]])
        # The direct sensor->standard certificate fails the same r-ai range,
        # because its pre-application envelope is still E0 around 293.15.
        self.assertIn(
            {"prefix": [], "certificate": "C1", "reason": "recognition_range_exceeded"},
            result["rejections"],
        )

    def test_range_tracking_shifts_with_each_certificate(self):
        self.post_ok("certificates", {
            "id": "C-MID", "source": "sensor", "target": "middle", "issuer": "mid",
            "input_unit": "K", "output_unit": "K", "min": "200", "max": "400",
            "scale": "1", "offset": "10", "standard_uncertainty": "0.01",
            "from": WINDOW_FROM, "until": WINDOW_UNTIL,
        })
        self.post_ok("certificates", {
            "id": "C-REF", "source": "middle", "target": "standard", "issuer": "issuer",
            "input_unit": "K", "output_unit": "K", "min": "200", "max": "400",
            "scale": "1", "offset": "0", "standard_uncertainty": "0.01",
            "from": WINDOW_FROM, "until": WINDOW_UNTIL,
        })
        self.post_ok("recognitions",
                     recognition("r-am", "auditor", "mid", min="290", max="310"))
        # This range covers the ORIGINAL envelope E0 but not the shifted E1.
        self.post_ok("recognitions",
                     recognition("r-ai", "auditor", "issuer", min="293.0", max="293.3"))

        result = self.preview()
        # The direct C1 route is supported (r-ai covers E0); the two-step
        # chain dies at C-REF because r-ai does not cover E1.
        self.assertEqual(result["status"], "UNIQUE_PATH", result)
        self.assertEqual(result["paths"][0]["certificates"], ["C1"])
        self.assertIn(
            {"prefix": ["C-MID"], "certificate": "C-REF",
             "reason": "recognition_range_exceeded"},
            result["rejections"],
        )


if __name__ == "__main__":
    unittest.main()
