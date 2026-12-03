"""Offline regression tests: never discover a router or open a network socket."""
import contextlib
import copy
import importlib.util
import io
import pathlib
import unittest
from unittest import mock

SOURCE = pathlib.Path(__file__).resolve().parents[1] / "server" / "portmap.py"
SPEC = importlib.util.spec_from_file_location("pvpn_portmap", SOURCE)
portmap = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(portmap)

LOCAL = "192.0.2.10"
WAN = "198.51.100.10"
URL = "http://192.0.2.1/control"
KIND = "urn:schemas-upnp-org:service:WANIPConnection:1"


def entry(protocol="TCP", internal_port=None, **overrides):
    result = {
        "NewInternalClient": LOCAL,
        "NewInternalPort": str(internal_port or (443 if protocol == "TCP" else 8443)),
        "NewPortMappingDescription": "independentvpn-tls" if protocol == "TCP" else "independentvpn-quic",
    }
    result.update(overrides)
    return result


class Gateway:
    def __init__(self):
        self.entries = {}
        self.calls = []
        self.query_error = None

    def call(self, url, kind, action, values):
        assert url == URL and kind == KIND
        self.calls.append((action, copy.deepcopy(values)))
        if action == "GetExternalIPAddress":
            return {"NewExternalIPAddress": WAN}
        key = (values["NewProtocol"], values["NewExternalPort"])
        assert values["NewRemoteHost"] == ""
        if action == "GetSpecificPortMappingEntry":
            if self.query_error:
                raise portmap.MappingError(self.query_error)
            if key not in self.entries:
                raise portmap.MappingError("714")
            return copy.deepcopy(self.entries[key])
        if action == "AddPortMapping":
            self.entries[key] = {name: str(values[name]) for name in (
                "NewInternalClient", "NewInternalPort", "NewPortMappingDescription")}
            return {}
        if action == "DeletePortMapping":
            del self.entries[key]
            return {}
        raise AssertionError("Unexpected SOAP action: " + action)

    def mutations(self):
        return [(action, values) for action, values in self.calls
                if action in {"AddPortMapping", "DeletePortMapping"}]


class StopAfterWaits:
    def __init__(self, count=1, before_stop=None):
        self.remaining = count
        self.before_stop = before_stop
        self.stopped = False

    def is_set(self):
        return self.stopped

    def set(self):
        self.stopped = True

    def wait(self, seconds):
        self.remaining -= 1
        if self.remaining <= 0:
            if self.before_stop:
                self.before_stop()
            self.set()
        return self.stopped


class PortmapTests(unittest.TestCase):
    def run_mapper(self, gateway, arguments, event=None):
        with mock.patch.object(portmap, "discover", return_value=(URL, KIND, LOCAL)), \
             mock.patch.object(portmap, "call", side_effect=gateway.call), \
             mock.patch.object(portmap.signal, "signal"), \
             mock.patch.object(portmap.threading, "Event", return_value=event or StopAfterWaits()), \
             mock.patch.object(portmap.socket, "socket", side_effect=AssertionError("Network access forbidden")), \
             mock.patch("sys.argv", ["portmap.py", *arguments]), \
             contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            portmap.main()

    def test_default_tcp_port_and_legacy_label(self):
        gateway = Gateway()
        self.run_mapper(gateway, ["--once"])
        self.assertEqual(gateway.entries, {("TCP", 24443): entry()})
        self.assertEqual([action for action, _ in gateway.mutations()], ["AddPortMapping"])

    def test_tcp_udp_coexist_and_delete_is_protocol_specific(self):
        gateway = Gateway()
        self.run_mapper(gateway, ["--once"])
        self.run_mapper(gateway, ["--protocol", "UDP", "--internal-port", "8443", "--once"])
        self.assertEqual(gateway.entries, {("TCP", 24443): entry(), ("UDP", 24443): entry("UDP")})
        gateway.calls.clear()
        self.run_mapper(gateway, ["--protocol", "UDP", "--internal-port", "8443", "--delete"])
        self.assertEqual(gateway.entries, {("TCP", 24443): entry()})
        self.assertTrue(all(values["NewProtocol"] == "UDP" for _, values in gateway.calls))

    def test_conflicting_host_or_internal_port_never_overwritten(self):
        for protocol in ("TCP", "UDP"):
            for changed in ({"NewInternalClient": "192.0.2.11"}, {"NewInternalPort": "9443"}):
                with self.subTest(protocol=protocol, changed=changed):
                    gateway = Gateway()
                    previous = entry(protocol, **changed)
                    gateway.entries[(protocol, 24443)] = previous
                    internal = "443" if protocol == "TCP" else "8443"
                    with self.assertRaises(SystemExit) as error:
                        self.run_mapper(gateway, ["--protocol", protocol, "--internal-port", internal, "--once"])
                    self.assertEqual(error.exception.code, 1)
                    self.assertEqual(gateway.entries[(protocol, 24443)], previous)
                    self.assertEqual(gateway.mutations(), [])

    def test_foreign_label_on_same_target_is_retained(self):
        gateway = Gateway()
        previous = entry("UDP", NewPortMappingDescription="another-service")
        gateway.entries[("UDP", 24443)] = previous
        self.run_mapper(gateway, ["--protocol", "UDP", "--internal-port", "8443", "--once"])
        self.assertEqual(gateway.entries[("UDP", 24443)], previous)
        self.assertEqual(gateway.mutations(), [])

    def test_explicit_delete_checks_label_host_and_internal_port(self):
        for changed in ({"NewPortMappingDescription": "independentvpn-tls"},
                        {"NewInternalClient": "192.0.2.11"}, {"NewInternalPort": "9443"}):
            with self.subTest(changed=changed):
                gateway = Gateway()
                previous = entry("UDP", **changed)
                gateway.entries[("UDP", 24443)] = previous
                self.run_mapper(gateway, ["--protocol", "UDP", "--internal-port", "8443", "--delete"])
                self.assertEqual(gateway.entries[("UDP", 24443)], previous)
                self.assertEqual(gateway.mutations(), [])

    def test_udp_renewal_and_shutdown_leave_tcp_untouched(self):
        gateway = Gateway()
        gateway.entries[("TCP", 24443)] = entry()
        self.run_mapper(gateway, ["--protocol", "UDP", "--internal-port", "8443"], StopAfterWaits(2))
        self.assertEqual(gateway.entries, {("TCP", 24443): entry()})
        mutations = gateway.mutations()
        self.assertEqual([action for action, _ in mutations], ["AddPortMapping", "AddPortMapping", "DeletePortMapping"])
        self.assertTrue(all(values["NewProtocol"] == "UDP" for _, values in gateway.calls))
        for action, values in mutations:
            if action == "AddPortMapping":
                self.assertEqual(values["NewLeaseDuration"], 600)
                self.assertEqual(values["NewPortMappingDescription"], "independentvpn-quic")

    def test_shutdown_does_not_delete_replaced_mapping(self):
        for changed in ({"NewPortMappingDescription": "other-service"},
                        {"NewInternalClient": "192.0.2.11"}, {"NewInternalPort": "9443"}):
            with self.subTest(changed=changed):
                gateway = Gateway()
                replacement = entry("UDP", **changed)
                event = StopAfterWaits(before_stop=lambda: gateway.entries.update({("UDP", 24443): replacement}))
                self.run_mapper(gateway, ["--protocol", "UDP", "--internal-port", "8443"], event)
                self.assertEqual(gateway.entries[("UDP", 24443)], replacement)
                self.assertNotIn("DeletePortMapping", [action for action, _ in gateway.calls])

    def test_wrong_wan_and_unknown_query_error_do_not_write(self):
        gateway = Gateway()
        with self.assertRaises(SystemExit):
            self.run_mapper(gateway, ["--public-address", "198.51.100.11", "--once"])
        self.assertEqual(gateway.mutations(), [])
        gateway = Gateway()
        gateway.query_error = "501"
        with self.assertRaises(SystemExit):
            self.run_mapper(gateway, ["--once"])
        self.assertEqual(gateway.mutations(), [])

    def test_invalid_protocol_and_port_rejected_before_discovery(self):
        for arguments in (["--protocol", "ICMP"], ["--port", "0"], ["--internal-port", "65536"]):
            with self.subTest(arguments=arguments):
                gateway = Gateway()
                with mock.patch.object(portmap, "discover", side_effect=AssertionError("Discovery must not run")), \
                     mock.patch.object(portmap, "call", side_effect=gateway.call), \
                     mock.patch("sys.argv", ["portmap.py", *arguments]), \
                     contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as error:
                        portmap.main()
                self.assertEqual(error.exception.code, 2)
                self.assertEqual(gateway.calls, [])


if __name__ == "__main__":
    unittest.main()
