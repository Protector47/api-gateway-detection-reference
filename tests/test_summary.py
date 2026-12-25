from api_gw_detect.cli import main


def test_summary_outputs_markdown(capsys):
    assert main(["summary"]) == 0
    out = capsys.readouterr().out
    assert "| Domain |" in out
    assert "enumeration_bola" in out
    assert "egress_and_routing" in out
    assert "| **Total** |" in out
