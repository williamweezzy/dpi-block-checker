import ipaddress
import unittest
from unittest.mock import patch

from web import probe


class ReportTests(unittest.TestCase):
    def test_intermediate_reply_is_not_service_availability(self):
        target = ipaddress.ip_address("1.1.1.1")
        router = ipaddress.ip_address("192.0.2.1")
        for replies in [[[(5, router, "")]], [[], [(7, router, "")]]]:
            with self.subTest(replies=replies), patch.object(probe, "tcp_route_probe", side_effect=replies):
                row = probe.assess_dpi(target, {"hop": 4})
                self.assertEqual(row["state"], "Ответ за DPI")
                self.assertNotIn("CheburCheck", row["summary"])

    def test_route_report_keeps_options_for_repeating_the_job(self):
        job = {"ips": ["1.1.1.1"], "port": 443, "method": "route",
               "prefix": "1.1.1.0/24", "reference": "1.1.1.2"}
        with patch.object(probe, "tcp_probe", return_value=(12, "")), \
                patch.object(probe, "tcp_route_probe", return_value=[]):
            report = probe.make_report(job, "XX", "test")
        for field in ("method", "port", "prefix", "reference"):
            self.assertEqual(report[field], job[field])
        self.assertEqual(report["rows"][0]["state"], "Не определено")
