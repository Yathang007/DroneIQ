from datetime import datetime
import pytest
from mission_extensions import PolicyPipeline, SecurityPolicy, validate_custom, DEFAULT_ROWS

@pytest.fixture
def pipeline():
    p=PolicyPipeline()
    yield p
    p.close()

def alerts(p, rule):
    return [a for a in p.security.get_all_alerts() if a.rule_name==rule]

@pytest.mark.parametrize('scenario,expected',[('normal_patrol',0),('midnight_loitering',1),('repeated_vehicle',1),('restricted_intrusion',1),('emergency',4)])
def test_default_policy_preserves_baseline(pipeline,scenario,expected):
    pipeline.run_mission(scenario)
    assert len(pipeline.security.get_all_alerts())==expected

def test_threshold_changes_trigger(pipeline):
    pipeline.set_policy(SecurityPolicy(loitering_seconds=60))
    pipeline.run_mission('midnight_loitering')
    assert alerts(pipeline,'NIGHT_LOITERING')[0].timestamp == datetime(2026,12,22,0,1,30)
    assert pipeline.get_summary()['security_policy']['loitering_seconds']==60

def test_restricted_monitoring_disabled(pipeline):
    pipeline.set_policy(SecurityPolicy(restricted_monitoring=False))
    pipeline.run_mission('restricted_intrusion')
    assert not alerts(pipeline,'RESTRICTED_ZONE')

def test_policy_isolation(pipeline):
    other=PolicyPipeline()
    try:
        pipeline.set_policy(SecurityPolicy(loitering_seconds=60))
        assert other.security.policy.loitering_seconds==180
    finally:
        other.close()

def test_invalid_battery_policy():
    with pytest.raises(ValueError):
        SecurityPolicy(low_battery=10,critical_battery=20)

def test_custom_mission(pipeline):
    rows=validate_custom(DEFAULT_ROWS,420)
    for _ in pipeline.stream_custom(rows,datetime(2026,12,22),420,80,35):
        pass
    assert pipeline.get_summary()['database']['frames']==15
    assert alerts(pipeline,'NIGHT_LOITERING')[0].track_id=='P101'
    assert alerts(pipeline,'NIGHT_LOITERING')[0].timestamp==datetime(2026,12,22,0,3,30)

def test_overlap_rejected():
    with pytest.raises(ValueError):
        validate_custom(DEFAULT_ROWS+DEFAULT_ROWS,420)
