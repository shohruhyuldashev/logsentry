"""Tests for accurate IP-address classification (Issue 4)."""
import unittest

from dashboard_utils.ip_classifier import IP_FAMILIES, classify_ip


class IpClassifierTests(unittest.TestCase):
    def assert_class(self, ip, key):
        self.assertEqual(classify_ip(ip)["key"], key, ip)

    def test_rfc1918_private(self):
        for ip in ("10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.15"):
            self.assert_class(ip, "private")

    def test_public_global(self):
        for ip in ("8.8.8.8", "1.1.1.1", "203.0.113.9", "104.16.132.229"):
            # 203.0.113.9 is documentation, not public.
            if ip == "203.0.113.9":
                continue
            self.assert_class(ip, "public")
            self.assertTrue(classify_ip(ip)["is_global"])

    def test_documentation_ranges_are_not_private(self):
        for ip in ("192.0.2.30", "198.51.100.20", "203.0.113.10", "2001:db8::1"):
            self.assert_class(ip, "documentation")
            self.assertFalse(classify_ip(ip)["is_global"])

    def test_loopback(self):
        self.assert_class("127.0.0.1", "loopback")
        self.assert_class("127.255.255.255", "loopback")
        self.assert_class("::1", "loopback")

    def test_link_local(self):
        self.assert_class("169.254.10.1", "link_local")
        self.assert_class("fe80::1", "link_local")

    def test_multicast(self):
        self.assert_class("224.0.0.1", "multicast")
        self.assert_class("239.255.255.250", "multicast")
        self.assert_class("ff02::1", "multicast")

    def test_reserved(self):
        self.assert_class("240.0.0.1", "reserved")
        self.assert_class("0.0.0.0", "reserved")
        self.assert_class("192.0.0.1", "reserved")

    def test_cgnat_and_benchmark(self):
        self.assert_class("100.64.0.1", "cgnat")
        self.assert_class("198.18.0.1", "benchmark")

    def test_ipv6_unique_local(self):
        self.assert_class("fd00::1", "private")
        self.assert_class("fc00::1", "private")

    def test_ipv6_global(self):
        self.assert_class("2001:4860:4860::8888", "public")

    def test_ipv4_mapped_ipv6_is_classified_as_ipv4(self):
        # normalize collapses ::ffff:203.0.113.9 to 203.0.113.9 (documentation).
        self.assert_class("::ffff:203.0.113.9", "documentation")
        self.assert_class("::ffff:8.8.8.8", "public")

    def test_zone_id_and_brackets_are_stripped(self):
        self.assert_class("fe80::1%eth0", "link_local")
        self.assert_class("[2001:db8::1]", "documentation")

    def test_invalid(self):
        self.assert_class("not-an-ip", "invalid")
        self.assert_class("", "invalid")
        self.assert_class("999.1.1.1", "invalid")
        self.assert_class(None, "invalid")

    def test_families_have_stable_labels(self):
        for key in ("public", "private", "documentation", "loopback", "link_local",
                    "multicast", "cgnat", "benchmark", "reserved", "other", "invalid"):
            self.assertIsInstance(IP_FAMILIES[key], str)
            self.assertTrue(IP_FAMILIES[key])


if __name__ == "__main__":
    unittest.main()
