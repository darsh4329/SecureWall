import pytest
from core.rules import RuleEngine

@pytest.fixture
def temp_rules_file(tmp_path):
    import json
    rules_data = [
        {
            "id": "RULE-TCP-BLOCK",
            "name": "Block direct TCP to port 4444",
            "action": "BLOCK",
            "direction": "outbound",
            "protocol": "TCP",
            "dst_port": 4444
        },
        {
            "id": "RULE-IP-SUBNET",
            "name": "Block subnet inbound",
            "action": "BLOCK",
            "direction": "inbound",
            "src_ip": "10.0.0.0/24",
            "protocol": "UDP"
        },
        {
            "id": "RULE-PROCESS",
            "name": "Allow system process DNS queries",
            "action": "ALLOW",
            "direction": "outbound",
            "process_name": "system.exe",
            "dst_port": 53
        }
    ]
    file_path = tmp_path / "test_rules.json"
    with open(file_path, "w") as f:
        json.dump(rules_data, f)
    return str(file_path)

def test_rule_engine_matching(temp_rules_file):
    engine = RuleEngine(rules_path=temp_rules_file)
    
    # 1. TCP port 4444 block rule test
    pkt1 = {
        "src_ip": "192.168.1.5",
        "dst_ip": "8.8.8.8",
        "src_port": 50123,
        "dst_port": 4444,
        "protocol": "TCP",
        "direction": "outbound",
        "process_name": "unknown.exe"
    }
    match1 = engine.match_packet(pkt1)
    assert match1 is not None
    assert match1["id"] == "RULE-TCP-BLOCK"
    assert match1["action"] == "BLOCK"

    # 2. Subnet range test
    pkt2 = {
        "src_ip": "10.0.0.55",
        "dst_ip": "192.168.1.5",
        "src_port": 53,
        "dst_port": 53,
        "protocol": "UDP",
        "direction": "inbound",
        "process_name": "dns.exe"
    }
    match2 = engine.match_packet(pkt2)
    assert match2 is not None
    assert match2["id"] == "RULE-IP-SUBNET"
    
    # Outside subnet range test
    pkt2_outside = {
        "src_ip": "10.0.1.55",
        "dst_ip": "192.168.1.5",
        "src_port": 53,
        "dst_port": 53,
        "protocol": "UDP",
        "direction": "inbound",
        "process_name": "dns.exe"
    }
    match2_outside = engine.match_packet(pkt2_outside)
    assert match2_outside is None

    # 3. Process match test
    pkt3 = {
        "src_ip": "192.168.1.5",
        "dst_ip": "8.8.8.8",
        "src_port": 50123,
        "dst_port": 53,
        "protocol": "UDP",
        "direction": "outbound",
        "process_name": "system.exe"
    }
    match3 = engine.match_packet(pkt3)
    assert match3 is not None
    assert match3["id"] == "RULE-PROCESS"
    assert match3["action"] == "ALLOW"
