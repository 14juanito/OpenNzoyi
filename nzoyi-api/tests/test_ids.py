"""Tests des connecteurs IDS (Suricata/Zeek/Snort) et de leur câblage RL.

Vérifie le parsing par format, le filtrage fenêtre+IP, le repli neutre (0 alerte
sans capteur), l'alimentation de l'état/récompense du dispatcher, et l'invariant
de non-couplage au cœur RL figé."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from ids import IDS, NullSensor, SnortSensor, SuricataSensor, ZeekSensor, build_sensor
from ids.base import parse_ts

ISO = "2025-01-02T14:32:05.000000+0000"
TS = parse_ts(ISO)
WIN = (TS - 5, TS + 5)          # fenêtre qui contient l'alerte
OUT = (TS + 100, TS + 200)      # fenêtre qui l'exclut


# ── Suricata (eve.json) ──────────────────────────────────────────────────────
def test_suricata_parses_and_filters(tmp_path: Path):
    eve = tmp_path / "eve.json"
    eve.write_text(
        f'{{"timestamp":"{ISO}","event_type":"alert","src_ip":"10.0.0.1",'
        f'"dest_ip":"10.0.0.5","alert":{{"signature":"ET SCAN Nmap","severity":2}}}}\n'
        f'{{"timestamp":"{ISO}","event_type":"flow","src_ip":"10.0.0.1","dest_ip":"10.0.0.5"}}\n'
    )
    s = SuricataSensor(str(eve))
    al = s.alerts_in_window(*WIN, src="10.0.0.1", dst="10.0.0.5")
    assert len(al) == 1 and al[0].signature == "ET SCAN Nmap" and al[0].severity == 2
    assert s.alerts_in_window(*OUT) == []                       # hors fenêtre
    assert s.alerts_in_window(*WIN, dst="10.0.0.9") == []       # mauvaise cible
    assert s.alerts_in_window(*WIN, src="10.0.0.1") == al       # filtre src OK


# ── Zeek (notice.log : JSON et TSV) ──────────────────────────────────────────
def test_zeek_json_and_tsv(tmp_path: Path):
    j = tmp_path / "notice.json"
    j.write_text(
        f'{{"ts":{TS},"note":"Scan::Port_Scan","msg":"scan",'
        f'"id.orig_h":"10.0.0.1","id.resp_h":"10.0.0.5"}}\n')
    assert len(ZeekSensor(str(j)).alerts_in_window(*WIN, dst="10.0.0.5")) == 1

    t = tmp_path / "notice.log"
    t.write_text(
        "#separator \\x09\n"
        "#fields\tts\tnote\tmsg\tid.orig_h\tid.resp_h\n"
        f"{TS}\tScan::Port_Scan\tscan\t10.0.0.1\t10.0.0.5\n")
    al = ZeekSensor(str(t)).alerts_in_window(*WIN, src="10.0.0.1")
    assert len(al) == 1 and al[0].signature == "Scan::Port_Scan"


# ── Snort (alert_json et fast) ───────────────────────────────────────────────
def test_snort_json_and_fast(tmp_path: Path):
    j = tmp_path / "alert_json.txt"
    j.write_text(
        f'{{"seconds":{TS},"msg":"MALWARE","src_addr":"10.0.0.1",'
        f'"dst_addr":"10.0.0.5","priority":1}}\n')
    al = SnortSensor(str(j)).alerts_in_window(*WIN, dst="10.0.0.5")
    assert len(al) == 1 and al[0].severity == 1

    now = datetime.now(timezone.utc)
    stamp = now.strftime("%m/%d-%H:%M:%S.000000")
    f = tmp_path / "alert.fast"
    f.write_text(
        f"{stamp}  [**] [1:2000001:0] ET POLICY [**] [Priority: 2] "
        f"{{TCP}} 10.0.0.1:443 -> 10.0.0.5:51000\n")
    nts = now.timestamp()
    al = SnortSensor(str(f)).alerts_in_window(nts - 5, nts + 5, dst="10.0.0.5")
    assert len(al) == 1 and "ET POLICY" in al[0].signature


# ── repli neutre : aucune alerte inventée ────────────────────────────────────
def test_null_sensor_and_default(monkeypatch):
    assert NullSensor().alerts_in_window(0, 9e9) == []
    monkeypatch.delenv("NZOYI_IDS_KIND", raising=False)
    assert build_sensor().kind == "none"
    assert build_sensor("suricata", "").kind == "none"          # kind sans chemin → none
    assert build_sensor("suricata", "/tmp/eve.json").kind == "suricata"


# ── intégration dispatcher : état + récompense depuis le capteur réel ────────
class _FakeSensor:
    kind = "fake"

    def alerts_in_window(self, start_ts, end_ts, *, src=None, dst=None):
        from ids.base import Alert
        return [Alert(ts=start_ts, signature="x", dest_ip="10.0.0.5")]  # 1 alerte

def _dispatcher():
    from agents.dispatcher import Dispatcher
    from graph.assets import AssetGraph
    from graph.exploration import ExplorationGraph
    from tools.registry import ToolRegistry
    return Dispatcher("t", {"cidrs": ["10.0.0.0/24"], "domains": []},
                      ExplorationGraph("t"), AssetGraph(), ToolRegistry(), object())

def test_dispatcher_reads_real_ids_into_state():
    IDS.set(_FakeSensor())
    try:
        d = _dispatcher()
        assert d._ids_count("10.0.0.5", 0, 9e9) == 1
        # Une IP littérale devient un filtre dst ; un hostname → None.
        assert d._dst_ip("10.0.0.5") == "10.0.0.5"
        assert d._dst_ip("http://app.lab/") is None
        # L'état perçu passe le bucket d'alertes à "1-3" (vient du cœur figé).
        assert d._state("10.0.0.5", "vuln")["alert_count_5min"] == "1-3"
    finally:
        IDS.reset()

def test_dispatcher_null_sensor_keeps_zero():
    IDS.reset()
    d = _dispatcher()
    assert d._ids_count("10.0.0.5", 0, 9e9) == 0
    assert d._state("10.0.0.5", "vuln")["alert_count_5min"] == "0"


# ── invariant : le package ids n'importe rien du cœur RL figé ────────────────
def test_ids_does_not_import_core():
    pkg = Path(__file__).resolve().parents[1] / "ids"
    for py in pkg.glob("*.py"):
        imports = [ln.strip() for ln in py.read_text().splitlines()
                   if ln.strip().startswith(("import ", "from "))]
        joined = "\n".join(imports)
        for bad in ("evasion", "q_learner", "nzoyi_core", "nzoyi-core", "from nzoyi"):
            assert bad not in joined, f"{py.name} importe le cœur figé ({bad})"
