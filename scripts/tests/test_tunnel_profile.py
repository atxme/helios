"""Tests de scripts/tunnel_profile.py : lecture des relevés et verdict.

Ni gateway ni Windows : seules les fonctions pures sont exercées.
"""

from pathlib import Path
import json
import sys
import unittest

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import tunnel_profile as tp  # noqa: E402


def mpstat(*seconds):
    """Un relevé `mpstat -o JSON` : une liste de {cœur: (idle, soft)} par seconde."""
    statistics = []
    for loads in seconds:
        cpu_load = [{"cpu": "all", "idle": 50.0, "soft": 0.0}]
        cpu_load += [{"cpu": name, "idle": idle, "soft": soft} for name, (idle, soft) in loads.items()]
        statistics.append({"cpu-load": cpu_load})
    return json.dumps({"sysstat": {"hosts": [{"statistics": statistics}]}})


class MpstatTest(unittest.TestCase):
    def test_keeps_the_worst_second_per_core_and_counts_saturation(self):
        cores = tp.parse_mpstat(mpstat({"0": (95.0, 1.0), "3": (5.0, 80.0)}, {"0": (40.0, 2.0), "3": (2.0, 85.0)}))
        self.assertNotIn("all", cores)
        self.assertAlmostEqual(cores["0"].busy, 60.0)
        self.assertEqual(cores["0"].saturated_seconds, 0)
        self.assertAlmostEqual(cores["3"].busy, 98.0)
        self.assertAlmostEqual(cores["3"].soft, 85.0)
        self.assertEqual(cores["3"].saturated_seconds, 2)


class WindowsTest(unittest.TestCase):
    def test_reads_semicolon_samples_and_skips_separators(self):
        text = "0,1;95;20;30\r\n0,2;10;0;0\r\n--\r\n0,1;50;5;5\r\nbruit\r\n"
        cores = tp.parse_windows(text)
        self.assertEqual(cores["0,1"].busy, 95.0)
        self.assertEqual(cores["0,1"].soft, 50.0)
        self.assertEqual(cores["0,1"].saturated_seconds, 1)
        self.assertEqual(cores["0,2"].saturated_seconds, 0)


class CountersTest(unittest.TestCase):
    def test_flat_counters_and_their_deltas(self):
        before = tp.parse_counters("wan rx_bytes 100\nudp: RcvbufErrors 3\nnic rx_missed 0\nuptime_cs 1000\n")
        after = tp.parse_counters("wan rx_bytes 1100\nudp: RcvbufErrors 5\nnic rx_missed 0\nuptime_cs 2000\n")
        deltas = tp.counter_deltas(before, after)
        self.assertEqual(deltas["wan rx_bytes"], 1000)
        self.assertEqual(deltas["udp: RcvbufErrors"], 2)
        self.assertEqual(deltas["uptime_cs"], 1000)
        self.assertAlmostEqual(tp.mbps(1_250_000, 100), 10.0)


class VerdictTest(unittest.TestCase):
    def test_names_a_saturated_softirq_core_and_local_drops(self):
        gateway = {"5": tp.CoreLoad(busy=99.0, soft=90.0, saturated_seconds=7)}
        lines = tp.verdict(gateway, {"udp: RcvbufErrors": 12}, {})
        self.assertIn("cœur 5 sature 7 s", lines[0])
        self.assertIn("softirq", lines[0])
        self.assertTrue(any("tampons de réception" in line for line in lines))

    def test_points_outside_both_machines_when_nothing_saturates(self):
        lines = tp.verdict({"0": tp.CoreLoad(busy=30.0)}, {"wan rx_dropped": 0}, {"0,0": tp.CoreLoad(busy=40.0)})
        self.assertEqual(len(lines), 1)
        self.assertIn("hors des deux machines", lines[0])

    def test_names_a_saturated_workstation_processor(self):
        windows = {"0,3": tp.CoreLoad(busy=100.0, soft=70.0, saturated_seconds=4)}
        lines = tp.verdict({}, {}, windows)
        self.assertIn("poste : le processeur 0,3 sature 4 s", lines[0])


if __name__ == "__main__":
    unittest.main()
